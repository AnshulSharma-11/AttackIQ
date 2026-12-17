package com.nexavise.sentinel;

import java.net.InetAddress;
import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/** Normalised finding, the common format every scanner result is converted to. */
record NF(String key, String title, String severity, Double cvss, String cve, String description, String remediation,
          List<String> tags, List<String> refs, boolean exploitKnown, Integer port, String tool, String evidence) {}

record Upsert(Finding finding, boolean created) {}

@Component
class Normalizer {
    static final Set<String> EXPLOIT_TAGS = Set.of("kev", "rce", "exploit", "unauth", "default-login");
    private static final String FIX_NET = "Restrict the port with a firewall allow-list, bind the service to a private interface and require authentication and TLS.";
    private static final String DB = "Database listeners should never be reachable from untrusted networks.";

    /** port -> {key, title, severity, cvss, why} */
    static final Map<Integer, String[]> EXPOSED = new LinkedHashMap<>();
    static {
        EXPOSED.put(21, new String[] {"exposed-ftp", "FTP service exposed", "medium", "5.3", "FTP sends credentials and data in cleartext."});
        EXPOSED.put(23, new String[] {"exposed-telnet", "Telnet service exposed", "high", "7.5", "Telnet sends credentials and commands in cleartext and is trivially brute-forced."});
        EXPOSED.put(445, new String[] {"exposed-smb", "SMB file sharing exposed", "high", "8.1", "SMB is a frequent target for credential relay, brute force and wormable exploits."});
        EXPOSED.put(1433, new String[] {"exposed-mssql", "Microsoft SQL Server port exposed", "high", "7.5", DB});
        EXPOSED.put(3306, new String[] {"exposed-mysql", "MySQL port exposed", "high", "7.5", DB});
        EXPOSED.put(3389, new String[] {"exposed-rdp", "Remote Desktop (RDP) exposed", "high", "8.1", "RDP is a top ransomware entry point (brute force, BlueKeep-class bugs)."});
        EXPOSED.put(5432, new String[] {"exposed-postgres", "PostgreSQL port exposed", "high", "7.5", DB});
        EXPOSED.put(5900, new String[] {"exposed-vnc", "VNC remote desktop exposed", "high", "8.0", "VNC often uses weak or no authentication and no encryption."});
        EXPOSED.put(6379, new String[] {"exposed-redis", "Redis exposed", "critical", "9.1", "Redis commonly runs without authentication and can be abused to write files or execute commands."});
        EXPOSED.put(9200, new String[] {"exposed-elasticsearch", "Elasticsearch HTTP API exposed", "high", "7.5", "Open Elasticsearch nodes frequently leak or allow deletion of data."});
        EXPOSED.put(11211, new String[] {"exposed-memcached", "Memcached exposed", "medium", "5.3", "Memcached has no authentication and is abused for data theft and amplification."});
        EXPOSED.put(27017, new String[] {"exposed-mongodb", "MongoDB port exposed", "high", "7.5", DB});
    }

    @Autowired SvcRepo svcs;
    @Autowired TechRepo techs;
    @Autowired VulnRepo vulns;
    @Autowired FindingRepo findings;
    @Autowired EvidenceRepo evidence;
    @Autowired HistoryRepo history;

    // ------------------------------------------------------------ rule-based findings from nmap services
    List<NF> nmapFindings(List<SvcD> services) {
        List<NF> out = new ArrayList<>();
        for (SvcD s : services) {
            String[] r = EXPOSED.get(s.port());
            if (r == null) continue;
            String ver = String.join(" ", Arrays.asList(s.product() == null ? "" : s.product(), s.version() == null ? "" : s.version())).trim();
            out.add(new NF("nmap:" + r[0], r[1], r[2], Double.parseDouble(r[3]), null, r[4], FIX_NET, List.of("exposure", "nmap"), List.of(), false, s.port(), "nmap",
                    (s.port() + "/" + s.protocol() + " open " + (s.service() == null ? "?" : s.service()) + " " + ver).trim()));
        }
        Optional<SvcD> http = services.stream().filter(s -> "http".equals(s.service())).findFirst();
        boolean https = services.stream().anyMatch(s -> "https".equals(s.service()));
        if (http.isPresent() && !https) {
            out.add(new NF("nmap:cleartext-http", "Web service available without HTTPS", "low", 3.7, null, "HTTP is served without a TLS-protected alternative.",
                    "Serve the site over HTTPS and redirect HTTP to HTTPS (HSTS).", List.of("tls", "nmap"), List.of(), false, http.get().port(), "nmap",
                    http.get().port() + "/tcp open http, no https listener found"));
        }
        return out;
    }

    // ------------------------------------------------------------ nuclei JSON -> finding
    NF nucleiFinding(Map<String, Object> item) {
        Map<String, Object> info = U.asMap(item.get("info"));
        String tid = U.clean(item.get("template-id") != null ? item.get("template-id") : item.get("templateID"), 120);
        if (tid.isEmpty()) return null;
        Map<String, Object> cls = U.asMap(info.get("classification"));
        Object cveRaw = cls.get("cve-id");
        String cve = null;
        if (cveRaw instanceof List<?> l && !l.isEmpty()) cve = U.clean(l.get(0), 40);
        else if (cveRaw instanceof String s && !s.isEmpty()) cve = U.clean(s, 40);
        if (cve != null && cve.isEmpty()) cve = null;
        List<String> tags = U.strs(info.get("tags"), 30, 15);
        String matched = U.clean(item.get("matched-at") != null ? item.get("matched-at") : item.get("host"), 300);
        Integer port = null;
        try {
            URI u = URI.create(matched.contains("://") ? matched : "//" + matched);
            port = u.getPort() != -1 ? u.getPort() : ("https".equals(u.getScheme()) ? Integer.valueOf(443) : "http".equals(u.getScheme()) ? Integer.valueOf(80) : null);
        } catch (IllegalArgumentException e) { /* port stays null */ }
        String matcher = U.clean(item.get("matcher-name"), 60);
        List<String> ev = new ArrayList<>(List.of("Template: " + tid, "Matched at: " + matched));
        if (!matcher.isEmpty()) ev.add("Matcher: " + matcher);
        int n = 0;
        for (Object x : U.asList(item.get("extracted-results"))) { if (n++ >= 10) break; ev.add("Extracted: " + U.clean(x, 300)); }
        if (item.get("curl-command") != null) ev.add("Reproduce: " + U.clean(item.get("curl-command"), 500));
        Object refsRaw = info.get("reference");
        List<String> refs = U.strs(refsRaw instanceof String s ? List.of(s) : refsRaw, 300, 8);
        String rem = U.clean(info.get("remediation"), 3000);
        return new NF("nuclei:" + tid + (matcher.isEmpty() ? "" : ":" + matcher), U.clean(info.get("name") != null ? info.get("name") : tid, 300), U.sev(info.get("severity")),
                U.dbl(cls.get("cvss-score")), cve, U.clean(info.get("description"), 3000),
                rem.isEmpty() ? "Apply the vendor fix or mitigation for this issue and re-scan." : rem, tags, refs,
                cve != null || tags.stream().anyMatch(EXPLOIT_TAGS::contains), port, "nuclei", U.clean(String.join("\n", ev), 4000));
    }

    // ------------------------------------------------------------ persistence helpers
    boolean upsertService(Asset a, SvcD d) {
        String proto = d.protocol() == null ? "tcp" : d.protocol();
        AssetSvc s = svcs.findByAssetId(a.id).stream().filter(x -> x.port == d.port() && proto.equals(x.protocol)).findFirst().orElse(null);
        boolean isNew = s == null;
        if (isNew) { s = new AssetSvc(); s.assetId = a.id; s.port = d.port(); s.protocol = proto; }
        if (d.service() != null) s.service = U.clean(d.service(), 60);
        if (d.product() != null) s.product = U.clean(d.product(), 120);
        if (d.version() != null) s.version = U.clean(d.version(), 80);
        if (d.http() != null) {
            Object st = d.http().get("status");
            s.httpStatus = st instanceof Number num ? num.intValue() : null;
            s.httpTitle = U.clean(d.http().get("title"), 200);
            String url = U.str(d.http().get("url"));
            s.httpUrl = U.clean(url != null ? url : ("https".equals(d.service()) ? "https" : "http") + "://" + (a.hostname != null ? a.hostname : a.ip) + ":" + d.port() + "/", 300);
        }
        s.state = "open";
        s.lastSeen = Instant.now();
        svcs.save(s);
        return isNew;
    }

    void upsertTech(Asset a, String name, String version, String source) {
        String n = U.clean(name, 80);
        if (n.isEmpty() || techs.findByAssetId(a.id).stream().anyMatch(t -> t.name.equalsIgnoreCase(n))) return;
        Technology t = new Technology();
        t.assetId = a.id; t.name = n; t.version = version == null || version.isEmpty() ? null : U.clean(version, 60); t.source = source;
        techs.save(t);
    }

    private static final Pattern SERVER = Pattern.compile("([A-Za-z\\-]+)[/ ]?([\\d][\\w.\\-]*)?");

    /** Persist DNS, services, technologies and derive status/exposure. Caller saves the asset. */
    void applyDiscovery(Asset a, Scanners.Disc res) {
        List<AssetSvc> before = svcs.findByAssetId(a.id);
        boolean hadServices = !before.isEmpty();
        a.dnsInfoJson = U.json(res.dns());
        if (res.ip() != null) a.ip = res.ip();
        boolean added = false;
        for (SvcD d : res.services()) {
            added |= upsertService(a, d);
            String server = d.http() == null ? null : U.str(d.http().get("server"));
            if (server != null) {
                Matcher m = SERVER.matcher(server);
                if (m.lookingAt()) upsertTech(a, m.group(1), m.group(2), "http-headers");
            }
            if (d.product() != null && ("http".equals(d.service()) || "https".equals(d.service()))) upsertTech(a, d.product(), d.version(), "service-banner");
        }
        Object dnsA = res.dns().get("A");
        if (!res.services().isEmpty() || (dnsA instanceof List<?> l && !l.isEmpty())) {
            a.lastSeen = Instant.now();
            a.status = hadServices && added ? "needs_review" : "active";   // new services on a known asset deserve a look
        } else {
            a.status = "inactive";
        }
        if ("unknown".equals(a.exposure) && a.ip != null) {
            try {
                if (a.ip.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
                    InetAddress ia = InetAddress.getByName(a.ip);
                    boolean priv = ia.isSiteLocalAddress() || ia.isLoopbackAddress() || ia.isLinkLocalAddress() || ia.isAnyLocalAddress() || ia.isMulticastAddress();
                    a.exposure = priv ? "internal" : "internet";
                }
            } catch (Exception e) { /* leave unknown */ }
        }
    }

    /** Create or update a finding. Identical issue on the same asset/port is the same finding (de-duplication). */
    Upsert upsertFinding(Asset a, NF nf) {
        Vulnerability v = vulns.findByVkey(nf.key()).orElse(null);
        if (v == null) {
            v = new Vulnerability();
            v.vkey = nf.key(); v.title = nf.title(); v.severity = nf.severity(); v.cvss = nf.cvss(); v.cve = nf.cve();
            v.description = nf.description(); v.remediation = nf.remediation(); v.refsJson = U.json(nf.refs()); v.tagsJson = U.json(nf.tags());
            v.exploitKnown = nf.exploitKnown();
            v = vulns.save(v);
        }
        AssetSvc svc = nf.port() == null ? null : svcs.findByAssetId(a.id).stream().filter(s -> s.port == nf.port()).findFirst().orElse(null);
        String dedup = U.sha(a.id + "|" + nf.key() + "|" + (nf.port() == null ? "" : nf.port())).substring(0, 40);
        Finding f = findings.findByProjectIdAndDedupKey(a.projectId, dedup).orElse(null);
        boolean created = f == null;
        if (created) {
            f = new Finding();
            f.projectId = a.projectId; f.assetId = a.id; f.vulnerabilityId = v.id; f.dedupKey = dedup; f.serviceId = svc == null ? null : svc.id;
            f.title = nf.title(); f.severity = nf.severity(); f.sourceTool = nf.tool(); f.status = "open";
            f = findings.save(f);
            FindingStatusHistory h = new FindingStatusHistory();
            h.findingId = f.id; h.newStatus = "open"; h.note = "Detected by " + nf.tool();
            history.save(h);
        } else {
            f.occurrences += 1;
            f.lastSeen = Instant.now();
            if ("resolved".equals(f.status)) {   // it came back
                FindingStatusHistory h = new FindingStatusHistory();
                h.findingId = f.id; h.oldStatus = "resolved"; h.newStatus = "open"; h.note = "Re-detected by " + nf.tool();
                history.save(h);
                f.status = "open";
            }
            f = findings.save(f);
        }
        FindingEvidence last = evidence.findFirstByFindingIdOrderByIdDesc(f.id).orElse(null);
        if (last == null || !Objects.equals(last.content, nf.evidence())) {   // identical evidence is not stored twice
            FindingEvidence e = new FindingEvidence();
            e.findingId = f.id; e.tool = nf.tool(); e.content = nf.evidence();
            evidence.save(e);
        }
        return new Upsert(f, created);
    }
}
