package com.nexavise.sentinel;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.function.BooleanSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Profile;
import org.springframework.context.event.EventListener;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/** Executes one scan job. Runs inside the isolated worker (profile "worker"), or inline in eager mode / seeding. */
@Component
class JobRunner {
    static final Set<String> DONE = Set.of("completed", "failed", "cancelled");

    @Autowired JobRepo jobs;
    @Autowired ScanRepo scans;
    @Autowired AssetRepo assets;
    @Autowired ProjectRepo projects;
    @Autowired ResultRepo results;
    @Autowired SvcRepo svcs;
    @Autowired Scanners scanners;
    @Autowired Normalizer norm;
    @Autowired Risk risk;
    @Autowired Access access;

    private void finalizeScan(Long scanId) {
        Scan scan = scans.findById(scanId).orElseThrow();
        List<ScanJob> js = jobs.findByScanIdOrderById(scanId);
        if (js.stream().anyMatch(j -> !DONE.contains(j.status))) return;
        scan.status = scan.cancelRequested ? "cancelled" : js.stream().allMatch(j -> "failed".equals(j.status)) ? "failed" : "completed";
        scan.finishedAt = Instant.now();
        scans.save(scan);
        Long org = projects.findById(scan.projectId).map(p -> p.orgId).orElse(null);
        access.log(org, null, "system:worker", "scan." + scan.status, scan.projectId, "scan", scan.id, "", null);
    }

    void process(long jobId) {
        ScanJob job = jobs.findById(jobId).orElse(null);
        if (job == null || !"queued".equals(job.status)) return;
        Scan scan = scans.findById(job.scanId).orElseThrow();
        Asset asset = assets.findById(job.assetId).orElseThrow();
        BooleanSupplier cancelled = () -> scans.findById(scan.id).map(s -> s.cancelRequested).orElse(false);

        if (scan.cancelRequested) {
            job.status = "cancelled"; job.finishedAt = Instant.now(); jobs.save(job);
            finalizeScan(scan.id);
            return;
        }
        job.status = "running"; job.startedAt = Instant.now(); jobs.save(job);
        if ("queued".equals(scan.status)) { scan.status = "running"; scan.startedAt = Instant.now(); scans.save(scan); }

        String raw = ""; int parsed = 0, created = 0, updated = 0;
        try {
            // Authorisation is re-verified at execution time, not only when the scan was requested.
            if (!asset.projectId.equals(scan.projectId) || !"approved".equals(asset.authorizationStatus))
                throw new IllegalStateException("Asset is not authorised for scanning");
            String host = asset.hostname != null ? asset.hostname : asset.ip;
            switch (job.tool) {
                case "discovery" -> {
                    Scanners.Disc res = scanners.discover(host, cancelled);
                    norm.applyDiscovery(asset, res);
                    assets.save(asset);
                    raw = U.json(U.m("ip", res.ip(), "dns", res.dns(), "services", res.services().size()));
                    parsed = res.services().size();
                }
                case "nmap" -> {
                    Scanners.NmapOut out = scanners.runNmap(host, cancelled);
                    raw = out.raw();
                    for (SvcD d : out.services()) {
                        norm.upsertService(asset, d);
                        if (d.product() != null && !"http".equals(d.service()) && !"https".equals(d.service())) norm.upsertTech(asset, d.product(), d.version(), "nmap");
                    }
                    List<NF> found = norm.nmapFindings(out.services());
                    parsed = found.size();
                    for (NF nf : found) { if (norm.upsertFinding(asset, nf).created()) created++; else updated++; }
                    asset.lastSeen = Instant.now();
                    if (!"needs_review".equals(asset.status)) asset.status = "active";
                    assets.save(asset);
                }
                case "nuclei" -> {
                    List<String> urls = new ArrayList<>();
                    for (AssetSvc s : svcs.findByAssetId(asset.id)) if (s.httpUrl != null) urls.add(s.httpUrl);
                    if ("url".equals(asset.assetType)) urls.add(asset.value);
                    Scanners.NucleiOut out = scanners.runNuclei(host, urls, cancelled);
                    raw = out.raw();
                    for (Map<String, Object> it : out.items()) {
                        NF nf = norm.nucleiFinding(it);
                        if (nf == null) continue;
                        parsed++;
                        if (norm.upsertFinding(asset, nf).created()) created++; else updated++;
                    }
                }
                default -> throw new IllegalStateException("Unknown tool " + job.tool);
            }
            ScanResult r = new ScanResult();
            r.jobId = job.id; r.raw = U.clean(raw, 200000); r.parsedCount = parsed;
            results.save(r);
            job.status = "completed"; job.findingsCreated = created; job.findingsUpdated = updated;
        } catch (ToolAborted e) {
            job.status = "cancelled"; job.error = "Cancelled by user";
        } catch (Exception e) {   // a failing job must never crash the worker
            job.status = "failed"; job.error = U.clean(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(), 500);
        }
        job.finishedAt = Instant.now();
        jobs.save(job);
        if ("completed".equals(job.status)) risk.recompute(scan.projectId);
        finalizeScan(scan.id);
    }
}

/** API side of the queue: only enqueues. Execution happens in the worker. */
@Component
class JobQueue {
    static final String KEY = "sentinel:jobs";
    @Autowired Cfg cfg;
    @Autowired StringRedisTemplate redis;
    @Autowired @Lazy JobRunner runner;

    void enqueue(long jobId) {
        if (cfg.eager) { runner.process(jobId); return; }   // tests / no-Redis dev only
        redis.opsForList().leftPush(KEY, String.valueOf(jobId));
    }

    /** Worker heartbeat (written by the worker, read by /admin/integrations). Null = worker not seen in the last 30s. */
    Map<String, Object> workerTools() {
        try {
            String s = redis.opsForValue().get("sentinel:worker:tools");
            return s == null ? null : U.map(s);
        } catch (Exception e) { return null; }
    }
}

/** Consumes the Redis queue. Active only with --spring.profiles.active=worker (separate container, no web server). */
@Component
@Profile("worker")
class WorkerLoop {
    private static final Logger log = LoggerFactory.getLogger(WorkerLoop.class);
    @Autowired StringRedisTemplate redis;
    @Autowired JobRunner runner;
    @Autowired Cfg cfg;

    @EventListener(ApplicationReadyEvent.class)
    void start() {
        for (int i = 0; i < Math.max(1, cfg.workerThreads); i++) {
            Thread t = new Thread(this::loop, "scan-worker-" + i);
            t.setDaemon(false);   // keeps the JVM alive: this profile has no web server
            t.start();
        }
        Thread hb = new Thread(this::heartbeat, "worker-heartbeat");
        hb.setDaemon(true);
        hb.start();
        log.info("Scanner worker started with {} threads (nmap={}, nuclei={})", cfg.workerThreads, Scanners.onPath("nmap"), Scanners.onPath("nuclei"));
    }

    private void loop() {
        while (!Thread.currentThread().isInterrupted()) {
            try {
                String id = redis.opsForList().rightPop(JobQueue.KEY, Duration.ofSeconds(2));
                if (id != null) runner.process(Long.parseLong(id));
            } catch (Exception e) {
                log.warn("worker loop error: {}", e.toString());
                try { Thread.sleep(2000); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
            }
        }
    }

    private void heartbeat() {
        while (true) {
            try {
                redis.opsForValue().set("sentinel:worker:tools", U.json(U.m("nmap", Scanners.onPath("nmap"), "nuclei", Scanners.onPath("nuclei"))), Duration.ofSeconds(30));
                Thread.sleep(10000);
            } catch (InterruptedException e) { return; } catch (Exception e) { try { Thread.sleep(5000); } catch (InterruptedException ie) { return; } }
        }
    }
}
