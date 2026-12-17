package com.nexavise.sentinel;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

/** JSON shapes returned by the API (snake_case keys; identical to the shapes the React UI consumes). */
@Component
class Views {
    @Autowired SvcRepo svcs;
    @Autowired TechRepo techs;
    @Autowired AssetRepo assets;
    @Autowired VulnRepo vulns;
    @Autowired UserRepo users;
    @Autowired JobRepo jobs;
    @Autowired NodeRepo nodes;
    @Autowired EdgeRepo edges;
    @Autowired FindingRepo findings;

    Map<String, Object> user(User u) {
        return U.m("id", u.id, "email", u.email, "name", u.name, "role", u.role, "is_active", u.active, "last_login", U.iso(u.lastLogin));
    }

    Map<String, Object> asset(Asset a, Double risk, Map<String, Integer> counts) {
        List<Map<String, Object>> sv = svcs.findByAssetId(a.id).stream().sorted(Comparator.comparingInt(s -> s.port))
                .map(s -> U.m("id", s.id, "port", s.port, "protocol", s.protocol, "service", s.service, "product", s.product, "version", s.version,
                        "http_url", s.httpUrl, "http_status", s.httpStatus, "http_title", s.httpTitle, "last_seen", U.iso(s.lastSeen)))
                .collect(Collectors.toList());
        List<Map<String, Object>> tc = techs.findByAssetId(a.id).stream().map(t -> U.m("name", t.name, "version", t.version)).collect(Collectors.toList());
        return U.m("id", a.id, "project_id", a.projectId, "value", a.value, "type", a.assetType, "hostname", a.hostname, "ip", a.ip,
                "criticality", a.criticality, "exposure", a.exposure, "status", a.status, "authorization_status", a.authorizationStatus,
                "authorization_note", a.authorizationNote, "dns_info", U.map(a.dnsInfoJson), "last_seen", U.iso(a.lastSeen), "created_at", U.iso(a.createdAt),
                "services", sv, "technologies", tc, "risk_score", risk, "finding_counts", counts == null ? new HashMap<>() : counts);
    }

    private static <T> Set<Long> ids(Collection<T> c, Function<T, Long> f) {
        return c.stream().map(f).filter(Objects::nonNull).collect(Collectors.toSet());
    }

    List<Map<String, Object>> findingList(List<Finding> fs, boolean detail) {
        Map<Long, Asset> am = assets.findAllById(ids(fs, f -> f.assetId)).stream().collect(Collectors.toMap(a -> a.id, a -> a));
        Map<Long, Vulnerability> vm = vulns.findAllById(ids(fs, f -> f.vulnerabilityId)).stream().collect(Collectors.toMap(v -> v.id, v -> v));
        Map<Long, User> um = users.findAllById(ids(fs, f -> f.assigneeId)).stream().collect(Collectors.toMap(u -> u.id, u -> u));
        Map<Long, AssetSvc> sm = svcs.findAllById(ids(fs, f -> f.serviceId)).stream().collect(Collectors.toMap(s -> s.id, s -> s));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Finding f : fs) {
            Vulnerability v = vm.get(f.vulnerabilityId);
            Asset a = am.get(f.assetId);
            User asg = f.assigneeId == null ? null : um.get(f.assigneeId);
            AssetSvc s = f.serviceId == null ? null : sm.get(f.serviceId);
            Map<String, Object> d = U.m("id", f.id, "project_id", f.projectId, "title", f.title, "severity", f.severity, "status", f.status,
                    "asset_id", f.assetId, "asset", a == null ? null : a.value, "port", s == null ? null : s.port, "source_tool", f.sourceTool,
                    "assignee", asg == null ? null : U.m("id", asg.id, "name", asg.name), "risk_score", f.riskScore, "occurrences", f.occurrences,
                    "cve", v == null ? null : v.cve, "first_seen", U.iso(f.firstSeen), "last_seen", U.iso(f.lastSeen));
            if (detail && v != null) {
                d.put("description", v.description); d.put("remediation", v.remediation); d.put("cvss", v.cvss);
                d.put("references", U.list(v.refsJson)); d.put("tags", U.list(v.tagsJson)); d.put("exploit_known", v.exploitKnown);
                d.put("risk_factors", U.list(f.riskFactorsJson));
            }
            out.add(d);
        }
        return out;
    }
    Map<String, Object> finding(Finding f, boolean detail) { return findingList(List.of(f), detail).get(0); }

    Map<String, Object> scan(Scan s) {
        List<ScanJob> js = jobs.findByScanIdOrderById(s.id);
        Map<Long, String> names = assets.findAllById(ids(js, j -> j.assetId)).stream().collect(Collectors.toMap(a -> a.id, a -> a.value));
        long done = js.stream().filter(j -> JobRunner.DONE.contains(j.status)).count();
        List<Map<String, Object>> jl = js.stream().map(j -> U.m("id", j.id, "asset_id", j.assetId, "asset", names.get(j.assetId), "tool", j.tool, "status", j.status,
                "error", j.error, "findings_created", j.findingsCreated, "findings_updated", j.findingsUpdated)).collect(Collectors.toList());
        return U.m("id", s.id, "project_id", s.projectId, "kind", s.kind, "scanners", U.list(s.scannersJson), "status", s.status, "created_at", U.iso(s.createdAt),
                "started_at", U.iso(s.startedAt), "finished_at", U.iso(s.finishedAt), "progress", js.isEmpty() ? 0 : Math.round(100.0 * done / js.size()), "jobs", jl);
    }

    Map<String, Object> path(AttackPath p, boolean detail) {
        List<AttackPathNode> ns = nodes.findByPathIdOrderByPos(p.id);
        Map<Long, Asset> am = assets.findAllById(ids(ns, n -> n.assetId)).stream().collect(Collectors.toMap(a -> a.id, a -> a));
        Asset entry = am.get(ns.stream().filter(n -> "entry".equals(n.role)).findFirst().get().assetId);
        Asset target = am.get(ns.stream().filter(n -> "target".equals(n.role)).findFirst().get().assetId);
        Map<String, Object> d = U.m("id", p.id, "project_id", p.projectId, "hops", p.hops, "risk_score", p.riskScore,
                "entry", entry.value, "target", target.value, "explanation", p.explanation);
        if (detail) {
            List<AttackPathEdge> es = edges.findByPathOrdered(p.id);
            Map<Long, Finding> edgeFindings = findings.findAllById(ids(es, e -> e.findingId)).stream().collect(Collectors.toMap(f -> f.id, f -> f));
            Map<Long, Finding> top = new HashMap<>();
            for (Finding f : findings.findByProjectId(p.projectId))
                if (!Risk.INACTIVE.contains(f.status) && am.containsKey(f.assetId) && (!top.containsKey(f.assetId) || f.riskScore > top.get(f.assetId).riskScore)) top.put(f.assetId, f);
            d.put("score_factors", U.list(p.scoreFactorsJson));
            d.put("nodes", ns.stream().map(n -> {
                Asset a = am.get(n.assetId);
                Finding t = top.get(n.assetId);
                return U.m("position", n.pos, "role", n.role, "asset_id", n.assetId, "value", a.value, "exposure", a.exposure, "criticality", a.criticality,
                        "top_finding", t == null ? null : U.m("id", t.id, "title", t.title, "severity", t.severity, "risk_score", t.riskScore));
            }).collect(Collectors.toList()));
            d.put("edges", es.stream().map(e -> U.m("position", e.pos, "from", e.fromAssetId, "to", e.toAssetId, "relation", e.relation, "reason", e.reason,
                    "finding", e.findingId != null && edgeFindings.containsKey(e.findingId) ? edgeFindings.get(e.findingId).title : null)).collect(Collectors.toList()));
        }
        return d;
    }
}

/** HTML reports. Every dynamic value goes through htmlEscape; reports contain no scripts. */
@Component
class ReportGen {
    private static final String CSS = "body{font:14px/1.5 'Segoe UI',system-ui,sans-serif;color:#1d2433;max-width:900px;margin:32px auto;padding:0 20px}"
            + "h1{font-size:26px;margin:0}h2{border-bottom:2px solid #0e7c86;padding-bottom:4px;margin-top:32px}table{border-collapse:collapse;width:100%;margin:8px 0}"
            + "th,td{border:1px solid #d5dbe3;padding:6px 8px;text-align:left;vertical-align:top}th{background:#eef2f6}"
            + "pre{background:#f3f5f7;padding:10px;white-space:pre-wrap;word-break:break-word;border-left:3px solid #0e7c86}"
            + ".s{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}.critical{background:#9f1239}.high{background:#c2410c}"
            + ".medium{background:#b7791f}.low{background:#2b6cb0}.info{background:#64748b}.muted{color:#64748b}.score{font-size:40px;font-weight:700}";

    @Autowired Risk risk;
    @Autowired AssetRepo assets;
    @Autowired PathRepo paths;
    @Autowired Views views;
    @Autowired EvidenceRepo evidence;
    @Autowired VulnRepo vulns;
    @Autowired SvcRepo svcs;

    private static String e(Object x) { return HtmlUtils.htmlEscape(x == null ? "" : String.valueOf(x)); }
    private static String sev(String s) { return "<span class=\"s " + e(s) + "\">" + e(s) + "</span>"; }

    String[] build(Project project, String kind) {
        List<Finding> act = risk.active(project.id).stream().sorted((a, b) -> Double.compare(b.riskScore, a.riskScore)).collect(Collectors.toList());
        double sc = risk.projectScore(project.id);
        Map<Long, Risk.AssetRisk> risks = risk.assetRisks(project.id);
        Map<Long, Asset> am = assets.findByProjectId(project.id).stream().collect(Collectors.toMap(a -> a.id, a -> a));
        List<AttackPath> ps = paths.findByProjectIdOrderByRiskScoreDesc(project.id);
        String title = ("executive".equals(kind) ? "Executive Summary" : "Technical Vulnerability Report") + " - " + project.name;
        StringBuilder h = new StringBuilder();
        h.append("<!doctype html><html><head><meta charset='utf-8'><title>").append(e(title)).append("</title><style>").append(CSS).append("</style></head><body>");
        h.append("<h1>").append(e(title)).append("</h1><p class='muted'>Generated ")
                .append(e(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC).format(java.time.Instant.now()))).append(" by Nexavise Sentinel</p>");
        h.append("<h2>Overall risk</h2><div class='score'>").append(Math.round(sc)).append("<span class='muted' style='font-size:16px'> / 100 (").append(e(Risk.level(sc))).append(")</span></div>");
        List<String> parts = new ArrayList<>();
        for (String s : List.of("critical", "high", "medium", "low", "info")) parts.add(act.stream().filter(f -> f.severity.equals(s)).count() + " " + s);
        h.append("<p>").append(am.size()).append(" assets in scope, ").append(act.size()).append(" active findings: ").append(e(String.join(", ", parts))).append(".</p>");
        h.append("<h2>Highest-risk assets</h2><table><tr><th>Asset</th><th>Criticality</th><th>Exposure</th><th>Risk</th></tr>");
        risks.entrySet().stream().sorted((a, b) -> Double.compare(b.getValue().score(), a.getValue().score())).limit(5).forEach(en -> {
            Asset a = am.get(en.getKey());
            h.append("<tr><td>").append(e(a.value)).append("</td><td>").append(a.criticality).append("/5</td><td>").append(e(a.exposure)).append("</td><td>")
                    .append(Math.round(en.getValue().score())).append("</td></tr>");
        });
        h.append("</table><h2>Top attack paths</h2>");
        if (ps.isEmpty()) h.append("<p>No multi-step attack paths were identified.</p>");
        for (AttackPath p : ps.stream().limit("executive".equals(kind) ? 3 : 10).collect(Collectors.toList())) {
            Map<String, Object> d = views.path(p, false);
            h.append("<p><b>").append(e(d.get("entry"))).append(" &rarr; ").append(e(d.get("target"))).append("</b> (").append(p.hops).append(" hops, risk ")
                    .append(Math.round(p.riskScore)).append(")<br>").append(e(p.explanation)).append("</p>");
        }
        List<Finding> shown = "executive".equals(kind) ? act.stream().limit(5).collect(Collectors.toList()) : act;
        h.append("executive".equals(kind) ? "<h2>Priority findings</h2>" : "<h2>Findings</h2>");
        for (Finding f : shown) {
            Vulnerability v = vulns.findById(f.vulnerabilityId).orElseThrow();
            Asset a = am.get(f.assetId);
            AssetSvc s = f.serviceId == null ? null : svcs.findById(f.serviceId).orElse(null);
            h.append("<h3>").append(sev(f.severity)).append(" ").append(e(f.title)).append(" <span class='muted'>on ").append(e(a.value)).append(s != null ? ":" + s.port : "")
                    .append(" - risk ").append(Math.round(f.riskScore)).append(", ").append(e(f.status)).append("</span></h3>");
            if ("technical".equals(kind)) {
                h.append("<p>").append(e(v.description)).append("</p><table><tr><th>Risk factor</th><th>Points</th><th>Why</th></tr>");
                for (Object o : U.list(f.riskFactorsJson)) {
                    Map<String, Object> x = U.asMap(o);
                    h.append("<tr><td>").append(e(x.get("name"))).append("</td><td>").append(e(x.get("points"))).append("</td><td>").append(e(x.get("reason"))).append("</td></tr>");
                }
                h.append("</table>");
                evidence.findByFindingIdOrderByIdDesc(f.id).stream().limit(2).forEach(ev -> h.append("<pre>").append(e(ev.content)).append("</pre>"));
            }
            h.append("<p><b>Remediation:</b> ").append(e(v.remediation)).append("</p>");
        }
        if ("executive".equals(kind)) {
            h.append("<h2>Recommended next steps</h2><ol>");
            for (Finding f : act.stream().limit(3).collect(Collectors.toList()))
                h.append("<li>").append(e(vulns.findById(f.vulnerabilityId).orElseThrow().remediation)).append(" <span class='muted'>(").append(e(am.get(f.assetId).value)).append(")</span></li>");
            h.append("</ol>");
        }
        h.append("</body></html>");
        return new String[] {title, h.toString()};
    }
}
