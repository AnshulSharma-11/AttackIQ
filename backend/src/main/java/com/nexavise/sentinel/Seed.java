package com.nexavise.sentinel;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Demo data: an organisation, two users and a project of SIMULATED lab targets (*.lab.sentinel.local, never contacted).
 * The data flows through the real pipeline (discovery -> parsers -> dedup -> risk -> attack paths).
 */
@Component
class DemoSeeder {
    static final Object[][] ASSETS = {
            {"www.acme.lab.sentinel.local", 3, "internet"}, {"portal.acme.lab.sentinel.local", 3, "internet"},
            {"app01.corp.lab.sentinel.local", 4, "internal"}, {"db01.corp.lab.sentinel.local", 5, "internal"},
            {"files01.corp.lab.sentinel.local", 4, "internal"}, {"dev01.corp.lab.sentinel.local", 2, "internal"}};

    @Autowired OrgRepo orgs;
    @Autowired UserRepo users;
    @Autowired ProjectRepo projects;
    @Autowired AssetRepo assets;
    @Autowired LinkRepo links;
    @Autowired ScanRepo scans;
    @Autowired JobRepo jobs;
    @Autowired FindingRepo findings;
    @Autowired HistoryRepo history;
    @Autowired RiskRepo riskRepo;
    @Autowired JobRunner runner;
    @Autowired Risk risk;

    private void runInline(Long pid, List<Long> assetIds, List<String> tools, Long userId) {
        Scan s = new Scan();
        s.projectId = pid; s.kind = tools.equals(List.of("discovery")) ? "discovery" : "assessment"; s.scannersJson = U.json(tools); s.createdBy = userId;
        s = scans.save(s);
        List<ScanJob> js = new ArrayList<>();
        for (Long a : assetIds) for (String t : tools) { ScanJob j = new ScanJob(); j.scanId = s.id; j.assetId = a; j.tool = t; js.add(jobs.save(j)); }
        for (ScanJob j : js) runner.process(j.id);
    }

    boolean seed(String password) {
        if (orgs.findByName("Acme Corporation").isPresent()) return false;
        Organization org = new Organization();
        org.name = "Acme Corporation";
        org = orgs.save(org);
        User admin = newUser(org.id, "admin@sentinel.example", "Alex Admin", "admin", password);
        User analyst = newUser(org.id, "analyst@sentinel.example", "Ana Analyst", "analyst", password);
        Project proj = new Project();
        proj.orgId = org.id; proj.name = "Acme External Perimeter"; proj.description = "Demo project built from simulated lab targets";
        proj = projects.save(proj);
        Map<String, Long> ids = new LinkedHashMap<>();
        for (Object[] row : ASSETS) {
            Targets.Parsed t = Targets.parse((String) row[0]);
            Asset a = new Asset();
            a.projectId = proj.id; a.value = t.value(); a.assetType = t.type(); a.hostname = t.hostname(); a.ip = t.ip();
            a.criticality = (Integer) row[1]; a.exposure = (String) row[2]; a.authorizationStatus = "approved"; a.authorizedBy = admin.id;
            a.authorizedAt = Instant.now(); a.authorizationNote = "Simulated lab target (demo data)"; a.createdBy = admin.id;
            ids.put(a.value, assets.save(a).id);
        }
        List<Long> all = new ArrayList<>(ids.values());
        runInline(proj.id, all, List.of("discovery"), admin.id);   // discovery fills IPs so subnets can be inferred
        String[][] rel = {{"portal.acme.lab.sentinel.local", "app01.corp.lab.sentinel.local", "connects_to", "portal backend calls the app server API"},
                {"www.acme.lab.sentinel.local", "app01.corp.lab.sentinel.local", "credential_reuse", "shared deploy credentials"},
                {"app01.corp.lab.sentinel.local", "files01.corp.lab.sentinel.local", "trusts", "shared service account"}};
        for (String[] r : rel) {
            AssetLink l = new AssetLink();
            l.projectId = proj.id; l.srcId = ids.get(r[0]); l.dstId = ids.get(r[1]); l.relation = r[2]; l.note = r[3]; l.createdBy = admin.id;
            links.save(l);
        }
        runInline(proj.id, all, List.of("nmap", "nuclei"), admin.id);
        for (Finding f : findings.findByProjectId(proj.id)) {
            if (f.title.startsWith("Redis")) {
                f.status = "in_progress"; f.assigneeId = analyst.id;
                findings.save(f);
                FindingStatusHistory h = new FindingStatusHistory();
                h.findingId = f.id; h.oldStatus = "open"; h.newStatus = "in_progress"; h.userId = analyst.id; h.note = "Firewall change requested";
                history.save(h);
            }
        }
        risk.recompute(proj.id);
        double fin = riskRepo.findFirstByProjectIdOrderByIdDesc(proj.id).orElseThrow().score;
        int[] deltas = {-11, -9, -12, -6, -4, -2};
        for (int i = 0; i < deltas.length; i++) {   // illustrative history for the trend chart
            RiskScore r = new RiskScore();
            r.projectId = proj.id; r.score = Math.max(0, Math.round((fin + deltas[i]) * 10) / 10.0); r.detailJson = "{\"demo\":true}";
            r.createdAt = Instant.now().minus(Duration.ofDays(6 - i));
            riskRepo.save(r);
        }
        return true;
    }

    private User newUser(Long orgId, String email, String name, String role, String pw) {
        User u = new User();
        u.orgId = orgId; u.email = email; u.name = name; u.role = role; u.passwordHash = Pw.hash(pw);
        return users.save(u);
    }
}

@Component
@Profile("!worker")
class Bootstrap implements ApplicationRunner {
    private static final Logger log = LoggerFactory.getLogger(Bootstrap.class);
    @Autowired Cfg cfg;
    @Autowired UserRepo users;
    @Autowired OrgRepo orgs;
    @Autowired DemoSeeder seeder;

    @Override
    public void run(ApplicationArguments args) {
        if (users.count() == 0 && !cfg.bootEmail.isBlank() && !cfg.bootPw.isBlank()) {
            if (cfg.bootPw.length() < 10 || cfg.bootPw.length() > 72) throw new IllegalStateException("SENTINEL_BOOTSTRAP_ADMIN_PASSWORD must be 10 to 72 characters");
            Organization org = new Organization();
            org.name = "Default Organization";
            org = orgs.save(org);
            User u = new User();
            u.orgId = org.id; u.email = cfg.bootEmail.trim().toLowerCase(); u.name = "Administrator"; u.role = "admin"; u.passwordHash = Pw.hash(cfg.bootPw);
            users.save(u);
            log.info("Bootstrap administrator created: {}", u.email);
        }
        if (cfg.seedDemo) {
            String pw = cfg.demoPw;
            if (pw == null || pw.isBlank()) {
                byte[] b = new byte[12];
                new SecureRandom().nextBytes(b);
                pw = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
            }
            if (seeder.seed(pw))
                log.info("\nDemo data created.\n  admin   : admin@sentinel.example\n  analyst : analyst@sentinel.example\n  password: {}\n(shown once; set SENTINEL_DEMO_PASSWORD to choose your own)", pw);
            else log.info("Demo data already present; nothing changed.");
        }
    }
}
