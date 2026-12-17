package com.nexavise.sentinel;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Transparent risk engine. A finding's score is the sum of named, capped factors (max 100), stored with the
 * finding and shown in the UI so an analyst can always see why it scored what it did.
 */
@Component
class Risk {
    static final Map<String, Integer> SEV_PTS = Map.of("critical", 35, "high", 26, "medium", 16, "low", 8, "info", 2);
    static final Set<String> INACTIVE = Set.of("false_positive", "resolved");

    record Scored(double score, List<Map<String, Object>> factors) {}
    record AssetRisk(double score, Map<String, Integer> counts) {}

    @Autowired FindingRepo findings;
    @Autowired AssetRepo assets;
    @Autowired VulnRepo vulns;
    @Autowired PathRepo paths;
    @Autowired RiskRepo risks;
    @Autowired AttackPaths attackPaths;

    static String level(double s) { return s >= 75 ? "critical" : s >= 55 ? "high" : s >= 35 ? "medium" : "low"; }

    private static Map<String, Object> factor(String name, int pts, int max, String why) { return U.m("name", name, "points", pts, "max", max, "reason", why); }

    Scored score(Finding f, Asset a, Vulnerability v, boolean onPath) {
        List<Map<String, Object>> F = new ArrayList<>();
        F.add(factor("Severity", SEV_PTS.getOrDefault(f.severity, 2), 35, "Scanner rated this " + f.severity));
        int cv = v.cvss == null ? 0 : (int) Math.round(v.cvss);
        F.add(factor("CVSS", cv, 10, v.cvss != null ? "CVSS " + v.cvss : "No CVSS reported"));
        int ex = "internet".equals(a.exposure) ? 20 : "internal".equals(a.exposure) ? 4 : 8;
        String exWhy = "internet".equals(a.exposure) ? "Asset is reachable from the internet" : "internal".equals(a.exposure)
                ? "Asset is only reachable from the internal network" : "Exposure not yet determined, scored as partially exposed";
        F.add(factor("Internet exposure", ex, 20, exWhy));
        F.add(factor("Asset criticality", a.criticality * 4, 20, "Asset criticality " + a.criticality + "/5"));
        Set<String> tags = new HashSet<>();
        for (Object t : U.list(v.tagsJson)) tags.add(String.valueOf(t));
        int xp = Math.min(10, (v.cve != null && !v.cve.isEmpty() ? 5 : 0) + (tags.stream().anyMatch(Normalizer.EXPLOIT_TAGS::contains) ? 5 : 0));
        F.add(factor("Known exploitability", xp, 10, xp > 0 ? "Has a CVE and/or exploit-related tags" : "No known public exploit indicators"));
        F.add(factor("Attack-path involvement", onPath ? 5 : 0, 5, onPath ? "Asset is part of an identified attack path" : "Asset is not on any attack path"));
        int total = F.stream().mapToInt(x -> (Integer) x.get("points")).sum();
        if (INACTIVE.contains(f.status)) {
            F.add(factor("Status", -total, 0, "Marked " + f.status.replace('_', ' ') + ": not counted"));
            total = 0;
        } else if ("accepted_risk".equals(f.status)) {
            int cut = (int) Math.round(total * 0.6);
            F.add(factor("Status", -cut, 0, "Accepted risk: reduced by 60%"));
            total -= cut;
        }
        return new Scored(Math.min(100, Math.max(0, total)), F);
    }

    void scoreAll(Long pid, Set<Long> onPath) {
        Map<Long, Asset> am = assets.findByProjectId(pid).stream().collect(Collectors.toMap(a -> a.id, a -> a));
        Map<Long, Vulnerability> vm = new HashMap<>();
        List<Finding> fs = findings.findByProjectId(pid);
        for (Finding f : fs) {
            Asset a = am.get(f.assetId);
            Vulnerability v = vm.computeIfAbsent(f.vulnerabilityId, id -> vulns.findById(id).orElseThrow());
            if (a == null) continue;
            Scored s = score(f, a, v, onPath.contains(f.assetId));
            f.riskScore = s.score();
            f.riskFactorsJson = U.json(s.factors());
        }
        findings.saveAll(fs);
    }

    List<Finding> active(Long pid) { return findings.findByProjectId(pid).stream().filter(f -> !INACTIVE.contains(f.status)).collect(Collectors.toList()); }

    Map<Long, AssetRisk> assetRisks(Long pid) {
        Map<Long, Double> score = new HashMap<>();
        Map<Long, Map<String, Integer>> counts = new HashMap<>();
        for (Finding f : active(pid)) {
            score.merge(f.assetId, f.riskScore, Math::max);
            counts.computeIfAbsent(f.assetId, k -> new LinkedHashMap<>()).merge(f.severity, 1, Integer::sum);
        }
        Map<Long, AssetRisk> out = new HashMap<>();
        score.forEach((k, v) -> out.put(k, new AssetRisk(v, counts.get(k))));
        return out;
    }

    double projectScore(Long pid) {
        List<Double> top = active(pid).stream().map(f -> f.riskScore).sorted(Comparator.reverseOrder()).limit(5).collect(Collectors.toList());
        if (top.isEmpty()) return 0.0;
        double avg = top.stream().mapToDouble(Double::doubleValue).sum() / top.size();
        List<AttackPath> ps = paths.findByProjectIdOrderByRiskScoreDesc(pid);
        double v = ps.isEmpty() ? avg : avg * 0.7 + ps.get(0).riskScore * 0.3;
        return Math.round(v * 10) / 10.0;
    }

    void snapshot(Long pid) {
        List<Finding> act = active(pid);
        Map<String, Object> detail = U.m("critical", act.stream().filter(f -> "critical".equals(f.severity)).count(),
                "high", act.stream().filter(f -> "high".equals(f.severity)).count(), "open_findings", act.size());
        double score = projectScore(pid);
        RiskScore last = risks.findFirstByProjectIdOrderByIdDesc(pid).orElse(null);
        if (last != null && Duration.between(last.createdAt, Instant.now()).getSeconds() < 60) {
            last.score = score; last.detailJson = U.json(detail);
            risks.save(last);
            return;
        }
        RiskScore r = new RiskScore();
        r.projectId = pid; r.score = score; r.detailJson = U.json(detail);
        risks.save(r);
    }

    /** Score findings -> rebuild attack paths -> rescore (path bonus) -> snapshot. */
    void recompute(Long pid, boolean analyze) {
        scoreAll(pid, attackPaths.pathAssetIds(pid));
        if (analyze) {
            attackPaths.analyze(pid);
            scoreAll(pid, attackPaths.pathAssetIds(pid));
        }
        snapshot(pid);
    }
    void recompute(Long pid) { recompute(pid, true); }
}

/**
 * Attack-path intelligence. The graph lives in relational tables (assets = nodes, links + inferred same-/24 adjacency = edges)
 * and is searched in Java: an acceptable stand-in for Neo4j at MVP scale.
 * A foothold is an active finding of severity >= medium. A path starts at an internet-exposed foothold and ends at a
 * criticality >= 4 asset that has a weakness (max 4 hops, best path per entry/target pair).
 */
@Component
class AttackPaths {
    static final int MAX_HOPS = 4, MAX_PATHS = 25;
    static final Set<String> FOOTHOLD = Set.of("medium", "high", "critical");

    record E(long from, long to, String rel, String why) {}
    record State(long cur, List<Long> nodes, List<E> edges) {}
    record Cand(double score, List<Long> nodes, List<E> edges, List<Map<String, Object>> factors) {}

    @Autowired AssetRepo assetRepo;
    @Autowired FindingRepo findingRepo;
    @Autowired LinkRepo linkRepo;
    @Autowired PathRepo pathRepo;
    @Autowired NodeRepo nodeRepo;
    @Autowired EdgeRepo edgeRepo;

    private static String net24(String ip) {
        if (ip == null || !ip.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) return null;
        String[] p = ip.split("\\.");
        return p[0] + "." + p[1] + "." + p[2] + ".0/24";
    }

    private Map<Long, Map<Long, String[]>> adjacency(Long pid, Map<Long, Asset> assets) {
        Map<Long, Map<Long, String[]>> adj = new HashMap<>();
        for (AssetLink l : linkRepo.findByProjectId(pid)) {
            if (assets.containsKey(l.srcId) && assets.containsKey(l.dstId))
                adj.computeIfAbsent(l.srcId, k -> new LinkedHashMap<>()).put(l.dstId,
                        new String[] {l.relation, l.relation.replace('_', ' ') + (l.note == null || l.note.isEmpty() ? "" : " (" + l.note + ")")});
        }
        Map<String, List<Long>> nets = new HashMap<>();
        for (Asset a : assets.values()) { String n = net24(a.ip); if (n != null) nets.computeIfAbsent(n, k -> new ArrayList<>()).add(a.id); }
        nets.forEach((net, ids) -> {
            for (Long x : ids) for (Long y : ids)
                if (!x.equals(y)) adj.computeIfAbsent(x, k -> new LinkedHashMap<>()).putIfAbsent(y,
                        new String[] {"same_subnet", "both sit in " + net + ", so a compromised host can attempt lateral movement"});
        });
        return adj;
    }

    int analyze(Long pid) {
        Map<Long, Asset> assets = new LinkedHashMap<>();
        for (Asset a : assetRepo.findByProjectId(pid)) if (!"revoked".equals(a.authorizationStatus)) assets.put(a.id, a);
        Map<Long, List<Finding>> fs = new HashMap<>();
        for (Finding f : findingRepo.findByProjectId(pid))
            if (!Risk.INACTIVE.contains(f.status) && assets.containsKey(f.assetId)) fs.computeIfAbsent(f.assetId, k -> new ArrayList<>()).add(f);
        fs.values().forEach(l -> l.sort((x, y) -> Double.compare(y.riskScore, x.riskScore)));
        Map<Long, Map<Long, String[]>> adj = adjacency(pid, assets);
        Map<Long, Double> risk = new HashMap<>();
        for (Long id : assets.keySet()) risk.put(id, fs.containsKey(id) ? fs.get(id).get(0).riskScore : 0.0);
        Set<Long> foothold = new HashSet<>();
        fs.forEach((id, l) -> { if (l.stream().anyMatch(f -> FOOTHOLD.contains(f.severity))) foothold.add(id); });
        List<Long> entries = foothold.stream().filter(i -> "internet".equals(assets.get(i).exposure)).collect(Collectors.toList());
        Set<Long> targets = assets.values().stream().filter(a -> a.criticality >= 4 && fs.containsKey(a.id)).map(a -> a.id).collect(Collectors.toSet());
        Map<String, Cand> best = new LinkedHashMap<>();

        for (Long e : entries) {
            Deque<State> stack = new ArrayDeque<>();
            stack.push(new State(e, List.of(e), List.of()));
            while (!stack.isEmpty()) {
                State st = stack.pop();
                if (st.edges().size() >= MAX_HOPS) continue;
                for (Map.Entry<Long, String[]> nx : adj.getOrDefault(st.cur(), Map.of()).entrySet()) {
                    Long nxt = nx.getKey();
                    if (st.nodes().contains(nxt)) continue;
                    List<Long> n2 = new ArrayList<>(st.nodes()); n2.add(nxt);
                    List<E> e2 = new ArrayList<>(st.edges()); e2.add(new E(st.cur(), nxt, nx.getValue()[0], nx.getValue()[1]));
                    if (targets.contains(nxt)) offer(best, assets, risk, n2, e2);
                    if (foothold.contains(nxt)) stack.push(new State(nxt, n2, e2));
                }
            }
        }
        for (AttackPath old : pathRepo.findByProjectIdOrderByRiskScoreDesc(pid)) {
            nodeRepo.deleteAll(nodeRepo.findByPathIdOrderByPos(old.id));
            edgeRepo.deleteAll(edgeRepo.findByPathIdOrderByPos(old.id));
            pathRepo.delete(old);
        }
        List<Cand> ranked = best.values().stream().sorted((a, b) -> Double.compare(b.score(), a.score())).limit(MAX_PATHS).collect(Collectors.toList());
        for (Cand c : ranked) {
            List<Long> nodes = c.nodes();
            Finding top0 = fs.get(nodes.get(0)).get(0);
            StringBuilder ex = new StringBuilder("Entry: " + assets.get(nodes.get(0)).value + " is internet-facing and exposes '" + top0.title + "' (risk " + Math.round(top0.riskScore) + ").");
            for (E e : c.edges()) {
                Finding tb = fs.get(e.to()).get(0);
                ex.append(" From ").append(assets.get(e.from()).value).append(" the attacker reaches ").append(assets.get(e.to()).value).append(" via ").append(e.why())
                        .append("; it has '").append(tb.title).append("' (risk ").append(Math.round(tb.riskScore)).append(").");
            }
            Asset t = assets.get(nodes.get(nodes.size() - 1));
            ex.append(" Target: ").append(t.value).append(" is criticality ").append(t.criticality).append("/5, so compromise here has high business impact.");
            AttackPath p = new AttackPath();
            p.projectId = pid; p.entryAssetId = nodes.get(0); p.targetAssetId = t.id; p.hops = c.edges().size(); p.riskScore = c.score();
            p.scoreFactorsJson = U.json(c.factors()); p.explanation = ex.toString();
            p = pathRepo.save(p);
            for (int i = 0; i < nodes.size(); i++) {
                AttackPathNode n = new AttackPathNode();
                n.pathId = p.id; n.pos = i; n.assetId = nodes.get(i); n.role = i == 0 ? "entry" : i == nodes.size() - 1 ? "target" : "pivot";
                nodeRepo.save(n);
            }
            for (int i = 0; i < c.edges().size(); i++) {
                E e = c.edges().get(i);
                List<Finding> src = fs.get(e.from());
                Finding foot = src.stream().filter(f -> FOOTHOLD.contains(f.severity)).findFirst().orElse(src.get(0));
                AttackPathEdge ed = new AttackPathEdge();
                ed.pathId = p.id; ed.pos = i; ed.fromAssetId = e.from(); ed.toAssetId = e.to(); ed.relation = e.rel();
                ed.reason = e.why().length() > 500 ? e.why().substring(0, 500) : e.why(); ed.findingId = foot.id;
                edgeRepo.save(ed);
            }
        }
        return ranked.size();
    }

    private void offer(Map<String, Cand> best, Map<Long, Asset> assets, Map<Long, Double> risk, List<Long> nodes, List<E> edges) {
        Long t = nodes.get(nodes.size() - 1);
        double avg = nodes.stream().mapToDouble(risk::get).sum() / nodes.size();
        List<Map<String, Object>> fac = new ArrayList<>();
        fac.add(U.m("name", "Average weakness risk on path", "points", Math.round(avg * 0.6 * 10) / 10.0, "reason", "mean finding risk " + Math.round(avg) + " x 0.6"));
        fac.add(U.m("name", "Target criticality", "points", assets.get(t).criticality * 6, "reason", assets.get(t).value + " is criticality " + assets.get(t).criticality + "/5"));
        fac.add(U.m("name", "Internet entry point", "points", 10, "reason", assets.get(nodes.get(0)).value + " is exposed to the internet"));
        fac.add(U.m("name", "Hop penalty", "points", -3 * (edges.size() - 1), "reason", "Longer chains are harder to execute"));
        double sum = fac.stream().mapToDouble(x -> ((Number) x.get("points")).doubleValue()).sum();
        double score = Math.round(Math.min(100, Math.max(0, sum)) * 10) / 10.0;
        String key = nodes.get(0) + "-" + t;
        Cand old = best.get(key);
        if (old == null || score > old.score() || (score == old.score() && edges.size() < old.edges().size())) best.put(key, new Cand(score, new ArrayList<>(nodes), new ArrayList<>(edges), fac));
    }

    Set<Long> pathAssetIds(Long pid) {
        Set<Long> ids = new HashSet<>();
        List<Long> pids = pathRepo.findByProjectIdOrderByRiskScoreDesc(pid).stream().map(p -> p.id).collect(Collectors.toList());
        if (!pids.isEmpty()) for (AttackPathNode n : nodeRepo.findByPathIdIn(pids)) ids.add(n.assetId);
        return ids;
    }
}
