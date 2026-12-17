package com.nexavise.sentinel;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.annotation.*;

final class Pw {
    static final BCryptPasswordEncoder ENC = new BCryptPasswordEncoder();
    static final String EMAIL = "^[^@\\s]{1,64}@[^@\\s]+\\.[^@\\s]+$";
    static String hash(String p) { return ENC.encode(p); }
    static boolean ok(String p, String h) { return p != null && p.getBytes(StandardCharsets.UTF_8).length <= 72 && ENC.matches(p, h); }
}

// ------------------------------------------------------------------ auth
@RestController @RequestMapping("/auth")
class AuthController {
    record Login(String email, String password) {}
    record Refresh(String refreshToken) {}
    @Autowired UserRepo users;
    @Autowired ProjectRepo projects;
    @Autowired AuditRepo audits;
    @Autowired Access access;
    @Autowired Jwt jwt;
    @Autowired Cfg cfg;
    @Autowired Views views;

    private Map<String, Object> tokens(User u) {
        return U.m("access_token", jwt.make(u.id, "access", Duration.ofMinutes(cfg.accessMinutes)),
                "refresh_token", jwt.make(u.id, "refresh", Duration.ofDays(cfg.refreshDays)), "token_type", "bearer");
    }

    @PostMapping("/login")
    Map<String, Object> login(@RequestBody Login b, HttpServletRequest req) {
        String key = b.email() == null ? "" : b.email().trim().toLowerCase();
        if (!key.matches(Pw.EMAIL) || key.length() > 254 || b.password() == null || b.password().isEmpty() || b.password().length() > 200)
            throw new ApiException(422, "Enter a valid email and password");
        // brute-force throttle: stored in the audit log, so it is shared across API instances and survives restarts
        long fails = audits.countByActionAndUserEmailAndCreatedAtAfter("auth.login_failed", key, Instant.now().minus(Duration.ofMinutes(15)));
        if (fails >= 5) throw new ApiException(429, "Too many failed attempts. Try again in 15 minutes.");
        User u = users.findByEmail(key).orElse(null);
        if (u == null || !u.active || !Pw.ok(b.password(), u.passwordHash)) {
            access.log(u == null ? null : u.orgId, null, key, "auth.login_failed", null, null, null, key, req.getRemoteAddr());
            throw new ApiException(401, "Incorrect email or password");
        }
        u.lastLogin = Instant.now();
        users.save(u);
        access.audit(u, "auth.login", null, null, null, "", req);
        List<Map<String, Object>> ps = projects.findByOrgIdOrderByName(u.orgId).stream()
                .map(p -> U.m("id", p.id, "name", p.name, "description", p.description)).collect(Collectors.toList());
        Map<String, Object> out = tokens(u);
        out.put("user", views.user(u));
        out.put("projects", ps);
        return out;
    }

    @PostMapping("/refresh")
    Map<String, Object> refresh(@RequestBody Refresh b) {
        User u = users.findById(jwt.decode(b.refreshToken() == null ? "" : b.refreshToken(), "refresh")).orElse(null);
        if (u == null || !u.active) throw new ApiException(401, "Account disabled or not found");
        return tokens(u);
    }

    @GetMapping("/me")
    Map<String, Object> me(@RequestAttribute("user") User u) { return views.user(u); }
}

@RestController
class HealthController {
    @GetMapping("/health") Map<String, Object> health() { return U.m("status", "ok"); }
}

// ------------------------------------------------------------------ projects, users, admin
@RestController
class ProjectsController {
    record ProjectIn(String name, String description) {}
    record UserIn(String email, String name, String password, String role) {}
    @Autowired ProjectRepo projects;
    @Autowired UserRepo users;
    @Autowired AuditRepo audits;
    @Autowired Access access;
    @Autowired Views views;
    @Autowired JobQueue queue;
    @Autowired Cfg cfg;

    private Map<String, Object> p(Project x) { return U.m("id", x.id, "name", x.name, "description", x.description, "created_at", U.iso(x.createdAt)); }

    @GetMapping("/projects")
    List<Map<String, Object>> list(@RequestAttribute("user") User u) { return projects.findByOrgIdOrderByName(u.orgId).stream().map(this::p).collect(Collectors.toList()); }

    @PostMapping("/projects") @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> create(@RequestBody ProjectIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.admin(u);
        if (b.name() == null || b.name().trim().length() < 2 || b.name().length() > 120) throw new ApiException(422, "Project name must be 2 to 120 characters");
        if (projects.findByOrgIdAndName(u.orgId, b.name().trim()).isPresent()) throw new ApiException(409, "A project with that name already exists");
        Project x = new Project();
        x.orgId = u.orgId; x.name = b.name().trim(); x.description = b.description() == null ? "" : U.clean(b.description(), 1000);
        x = projects.save(x);
        access.audit(u, "project.create", x.id, "project", x.id, "", req);
        return p(x);
    }

    @GetMapping("/projects/{pid}")
    Map<String, Object> get(@PathVariable("pid") Long pid, @RequestAttribute("user") User u) { return p(access.project(u, pid)); }

    @PatchMapping("/projects/{pid}")
    Map<String, Object> patch(@PathVariable("pid") Long pid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.admin(u);
        Project x = access.project(u, pid);
        if (b.get("name") != null) x.name = U.clean(b.get("name"), 120);
        if (b.get("description") != null) x.description = U.clean(b.get("description"), 1000);
        x = projects.save(x);
        access.audit(u, "project.update", x.id, "project", x.id, "", req);
        return p(x);
    }

    @GetMapping("/users")
    List<Map<String, Object>> colleagues(@RequestAttribute("user") User u) {
        return users.findByOrgId(u.orgId).stream().filter(x -> x.active).sorted(Comparator.comparing(x -> x.name)).map(views::user).collect(Collectors.toList());
    }

    @GetMapping("/admin/users")
    List<Map<String, Object>> adminUsers(@RequestAttribute("user") User u) {
        access.admin(u);
        return users.findByOrgId(u.orgId).stream().sorted(Comparator.comparing(x -> x.name)).map(views::user).collect(Collectors.toList());
    }

    @PostMapping("/admin/users") @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> createUser(@RequestBody UserIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.admin(u);
        String role = b.role() == null ? "analyst" : b.role();
        if (!role.equals("admin") && !role.equals("analyst")) throw new ApiException(422, "Role must be admin or analyst");
        String email = b.email() == null ? "" : b.email().trim().toLowerCase();
        if (!email.matches(Pw.EMAIL) || email.length() > 254) throw new ApiException(422, "Enter a valid email");
        if (b.name() == null || b.name().isBlank() || b.name().length() > 120) throw new ApiException(422, "Enter a name");
        if (b.password() == null || b.password().length() < 10 || b.password().length() > 72) throw new ApiException(422, "Password must be 10 to 72 characters");
        if (users.findByEmail(email).isPresent()) throw new ApiException(409, "That email is already registered");
        User n = new User();
        n.orgId = u.orgId; n.email = email; n.name = U.clean(b.name(), 120); n.role = role; n.passwordHash = Pw.hash(b.password());
        n = users.save(n);
        access.audit(u, "user.create", null, "user", n.id, email + " as " + role, req);
        return views.user(n);
    }

    @PatchMapping("/admin/users/{uid}")
    Map<String, Object> patchUser(@PathVariable("uid") Long uid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.admin(u);
        User t = users.findById(uid).orElse(null);
        if (t == null || !t.orgId.equals(u.orgId)) throw new ApiException(404, "User not found");
        String role = U.str(b.get("role"));
        Boolean active = b.get("is_active") instanceof Boolean x ? x : null;
        if (t.id.equals(u.id) && (Boolean.FALSE.equals(active) || (role != null && !role.equals("admin")))) throw new ApiException(400, "You cannot demote or disable your own account");
        if (role != null) {
            if (!role.equals("admin") && !role.equals("analyst")) throw new ApiException(422, "Role must be admin or analyst");
            t.role = role;
        }
        if (active != null) t.active = active;
        String pw = U.str(b.get("password"));
        if (pw != null) {
            if (pw.length() < 10 || pw.length() > 72) throw new ApiException(422, "Password must be 10 to 72 characters");
            t.passwordHash = Pw.hash(pw);
        }
        t = users.save(t);
        access.audit(u, "user.update", null, "user", t.id, "role=" + t.role + " active=" + t.active + " password_changed=" + (pw != null), req);
        return views.user(t);
    }

    @GetMapping("/admin/audit-logs")
    List<Map<String, Object>> auditLogs(@RequestParam(value = "limit", defaultValue = "100") int limit, @RequestParam(value = "project_id", required = false) Long projectId,
                                        @RequestParam(value = "action", required = false) String action, @RequestAttribute("user") User u) {
        access.admin(u);
        return audits.findByOrgIdOrderByIdDesc(u.orgId, PageRequest.of(0, 500)).stream()
                .filter(a -> projectId == null || projectId.equals(a.projectId))
                .filter(a -> action == null || action.isEmpty() || a.action.startsWith(action))
                .limit(Math.min(Math.max(limit, 1), 500))
                .map(a -> U.m("id", a.id, "at", U.iso(a.createdAt), "user", a.userEmail, "action", a.action, "target_type", a.targetType, "target_id", a.targetId,
                        "detail", a.detail, "ip", a.ipAddress, "project_id", a.projectId)).collect(Collectors.toList());
    }

    @GetMapping("/admin/integrations")
    Map<String, Object> integrations(@RequestAttribute("user") User u) {
        access.admin(u);
        Map<String, Object> tools = cfg.eager ? U.m("nmap", Scanners.onPath("nmap"), "nuclei", Scanners.onPath("nuclei")) : queue.workerTools();
        boolean up = tools != null;
        if (tools == null) tools = U.m("nmap", false, "nuclei", false);
        return U.m("worker", up ? "online" : "unreachable", "queue", cfg.eager ? "inline (eager)" : "redis",
                "tools", List.of(U.m("name", "nmap", "purpose", "Service and version detection", "installed", Boolean.TRUE.equals(tools.get("nmap"))),
                        U.m("name", "nuclei", "purpose", "Template-based vulnerability checks (non-destructive tags only)", "installed", Boolean.TRUE.equals(tools.get("nuclei"))),
                        U.m("name", "discovery", "purpose", "DNS, TCP connect and HTTP probing (built in)", "installed", true)));
    }
}

// ------------------------------------------------------------------ assets
@RestController @RequestMapping("/assets")
class AssetsController {
    record AssetIn(Long projectId, String value, Integer criticality, String exposure, String authorizationNote, Boolean confirmAuthorized) {}
    static final Set<String> EXPOSURE = Set.of("internet", "internal", "unknown");
    @Autowired AssetRepo assets;
    @Autowired TechRepo techs;
    @Autowired LinkRepo links;
    @Autowired FindingRepo findings;
    @Autowired Access access;
    @Autowired Views views;
    @Autowired Risk risk;

    private Map<String, Object> ser(Asset a, Map<Long, Risk.AssetRisk> rs) {
        Risk.AssetRisk r = rs.get(a.id);
        return views.asset(a, r == null ? null : r.score(), r == null ? null : r.counts());
    }

    @GetMapping
    List<Map<String, Object>> list(@RequestParam("project_id") Long pid, @RequestParam(value = "q", required = false) String q, @RequestParam(value = "type", required = false) String type,
                                   @RequestParam(value = "exposure", required = false) String exposure, @RequestParam(value = "status", required = false) String status,
                                   @RequestParam(value = "technology", required = false) String technology, @RequestParam(value = "authorization", required = false) String authorization,
                                   @RequestAttribute("user") User u) {
        access.project(u, pid);
        Map<Long, Risk.AssetRisk> rs = risk.assetRisks(pid);
        return assets.findByProjectId(pid).stream()
                .filter(a -> q == null || q.isEmpty() || a.value.toLowerCase().contains(q.toLowerCase()))
                .filter(a -> type == null || type.isEmpty() || type.equals(a.assetType))
                .filter(a -> exposure == null || exposure.isEmpty() || exposure.equals(a.exposure))
                .filter(a -> status == null || status.isEmpty() || status.equals(a.status))
                .filter(a -> authorization == null || authorization.isEmpty() || authorization.equals(a.authorizationStatus))
                .filter(a -> technology == null || technology.isEmpty() || techs.findByAssetId(a.id).stream().anyMatch(t -> t.name.toLowerCase().contains(technology.toLowerCase())))
                .sorted(Comparator.comparing(a -> a.value)).map(a -> ser(a, rs)).collect(Collectors.toList());
    }

    @PostMapping @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> create(@RequestBody AssetIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.project(u, b.projectId());
        if (!Boolean.TRUE.equals(b.confirmAuthorized())) throw new ApiException(422, "Confirm that you are authorised to assess this asset");
        String exp = b.exposure() == null ? "unknown" : b.exposure();
        if (!EXPOSURE.contains(exp)) throw new ApiException(422, "Exposure must be internet, internal or unknown");
        int crit = b.criticality() == null ? 3 : b.criticality();
        if (crit < 1 || crit > 5) throw new ApiException(422, "Criticality must be 1 to 5");
        Targets.Parsed t = Targets.parse(b.value());
        if (assets.findByProjectIdAndValue(b.projectId(), t.value()).isPresent()) throw new ApiException(409, "This asset is already in the project");
        boolean approved = "admin".equals(u.role);   // analysts' assets wait for admin approval before any scan can run
        Asset a = new Asset();
        a.projectId = b.projectId(); a.value = t.value(); a.assetType = t.type(); a.hostname = t.hostname(); a.ip = t.ip();
        a.criticality = crit; a.exposure = exp; a.createdBy = u.id; a.authorizationNote = b.authorizationNote() == null ? "" : U.clean(b.authorizationNote(), 500);
        a.authorizationStatus = approved ? "approved" : "pending";
        if (approved) { a.authorizedBy = u.id; a.authorizedAt = Instant.now(); }
        a = assets.save(a);
        access.audit(u, "asset.create", a.projectId, "asset", a.id, a.value + " authorization=" + a.authorizationStatus, req);
        return views.asset(a, null, null);
    }

    @GetMapping("/{aid}")
    Map<String, Object> get(@PathVariable("aid") Long aid, @RequestAttribute("user") User u) {
        Asset a = access.asset(u, aid);
        Map<String, Object> d = ser(a, risk.assetRisks(a.projectId));
        d.put("findings", views.findingList(findings.findByAssetId(a.id).stream().sorted((x, y) -> Double.compare(y.riskScore, x.riskScore)).collect(Collectors.toList()), false));
        Map<Long, String> names = assets.findByProjectId(a.projectId).stream().collect(Collectors.toMap(x -> x.id, x -> x.value));
        d.put("links", links.findBySrcIdOrDstId(a.id, a.id).stream().map(l -> U.m("id", l.id, "src", l.srcId, "dst", l.dstId, "src_value", names.get(l.srcId),
                "dst_value", names.get(l.dstId), "relation", l.relation, "note", l.note)).collect(Collectors.toList()));
        return d;
    }

    @PatchMapping("/{aid}")
    Map<String, Object> patch(@PathVariable("aid") Long aid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        Asset a = access.asset(u, aid);
        boolean recompute = false;
        if (b.get("authorization_status") != null) {
            access.admin(u);   // only administrators approve or revoke scan authorisation
            String s = U.str(b.get("authorization_status"));
            if (!Set.of("pending", "approved", "revoked").contains(s)) throw new ApiException(422, "Invalid authorisation status");
            a.authorizationStatus = s; a.authorizedBy = u.id; a.authorizedAt = Instant.now(); recompute = true;
        }
        if (b.get("exposure") != null) {
            String s = U.str(b.get("exposure"));
            if (!EXPOSURE.contains(s)) throw new ApiException(422, "Invalid exposure");
            a.exposure = s; recompute = true;
        }
        if (b.get("status") != null) {
            String s = U.str(b.get("status"));
            if (!Set.of("active", "inactive", "needs_review").contains(s)) throw new ApiException(422, "Invalid status");
            a.status = s;
        }
        if (b.get("criticality") instanceof Number n) {
            if (n.intValue() < 1 || n.intValue() > 5) throw new ApiException(422, "Criticality must be 1 to 5");
            a.criticality = n.intValue(); recompute = true;
        }
        if (b.get("authorization_note") != null) a.authorizationNote = U.clean(b.get("authorization_note"), 500);
        a = assets.save(a);
        access.audit(u, "asset.update", a.projectId, "asset", a.id, U.json(b), req);
        if (recompute) risk.recompute(a.projectId);
        return views.asset(a, null, null);
    }

    @PostMapping("/{aid}/links") @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> addLink(@PathVariable("aid") Long aid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        Asset a = access.asset(u, aid);
        Long targetId = b.get("target_asset_id") instanceof Number n ? n.longValue() : null;
        Asset t = access.asset(u, targetId);
        String rel = b.get("relation") == null ? "connects_to" : U.str(b.get("relation"));
        if (!rel.matches("^(connects_to|trusts|credential_reuse|network_adjacent|hosts)$")) throw new ApiException(422, "Invalid relationship");
        if (!a.projectId.equals(t.projectId) || a.id.equals(t.id)) throw new ApiException(422, "Link two different assets of the same project");
        if (links.findBySrcIdAndDstIdAndRelation(a.id, t.id, rel).isPresent()) throw new ApiException(409, "Link already exists");
        AssetLink l = new AssetLink();
        l.projectId = a.projectId; l.srcId = a.id; l.dstId = t.id; l.relation = rel; l.note = U.clean(b.get("note"), 300); l.createdBy = u.id;
        l = links.save(l);
        access.audit(u, "asset.link", a.projectId, "asset", a.id, a.value + " -[" + rel + "]-> " + t.value, req);
        risk.recompute(a.projectId);
        return U.m("id", l.id);
    }

    @DeleteMapping("/{aid}/links/{lid}") @ResponseStatus(HttpStatus.NO_CONTENT)
    void delLink(@PathVariable("aid") Long aid, @PathVariable("lid") Long lid, @RequestAttribute("user") User u, HttpServletRequest req) {
        Asset a = access.asset(u, aid);
        AssetLink l = links.findById(lid).orElse(null);
        if (l == null || !l.projectId.equals(a.projectId) || (!aid.equals(l.srcId) && !aid.equals(l.dstId))) throw new ApiException(404, "Link not found");
        links.delete(l);
        access.audit(u, "asset.unlink", a.projectId, "asset", a.id, "", req);
        risk.recompute(a.projectId);
    }
}

// ------------------------------------------------------------------ scans & discovery
@Component
class ScanService {
    @Autowired Access access;
    @Autowired AssetRepo assets;
    @Autowired ScanRepo scans;
    @Autowired JobRepo jobs;
    @Autowired JobQueue queue;
    @Autowired Views views;

    Map<String, Object> create(User u, HttpServletRequest req, Long pid, List<Long> assetIds, List<String> tools, String kind) {
        Project p = access.project(u, pid);
        if (assetIds == null || assetIds.isEmpty() || assetIds.size() > 50) throw new ApiException(422, "Select 1 to 50 assets");
        Set<Long> ids = new LinkedHashSet<>(assetIds);
        List<Asset> as = assets.findAllById(ids).stream().filter(a -> a.projectId.equals(p.id)).collect(Collectors.toList());
        if (as.size() != ids.size()) throw new ApiException(404, "One or more assets were not found in this project");
        List<String> blocked = as.stream().filter(a -> !"approved".equals(a.authorizationStatus)).map(a -> a.value).collect(Collectors.toList());
        if (!blocked.isEmpty())   // hard authorisation gate: never queue work for an unapproved asset
            throw new ApiException(403, "Scanning requires administrator-approved authorisation for: " + String.join(", ", blocked));
        Scan s = new Scan();
        s.projectId = p.id; s.kind = kind; s.scannersJson = U.json(tools); s.createdBy = u.id;
        s = scans.save(s);
        List<ScanJob> js = new ArrayList<>();
        for (Asset a : as) for (String t : tools) {
            ScanJob j = new ScanJob();
            j.scanId = s.id; j.assetId = a.id; j.tool = t;
            js.add(jobs.save(j));
        }
        access.audit(u, kind + ".start", p.id, "scan", s.id, "tools=" + String.join(",", tools) + " assets=" + as.stream().map(a -> a.value).collect(Collectors.joining(",")), req);
        try {
            for (ScanJob j : js) queue.enqueue(j.id);   // the API only enqueues; execution happens in the worker container
        } catch (Exception e) {   // broker down
            Scan f = scans.findById(s.id).orElseThrow();
            f.status = "failed"; f.finishedAt = Instant.now();
            scans.save(f);
            for (ScanJob j : jobs.findByScanIdOrderById(s.id)) {
                if ("queued".equals(j.status)) { j.status = "failed"; j.error = "Job queue unavailable"; jobs.save(j); }
            }
        }
        return views.scan(scans.findById(s.id).orElseThrow());
    }
}

@RestController
class ScansController {
    record ScanIn(Long projectId, List<Long> assetIds, List<String> scanners) {}
    record DiscoveryIn(Long projectId, List<Long> assetIds) {}
    static final Set<String> TOOLS = Set.of("nmap", "nuclei");
    @Autowired ScanService service;
    @Autowired ScanRepo scans;
    @Autowired JobRepo jobs;
    @Autowired Access access;
    @Autowired Views views;

    private Scan scanFor(User u, Long id) {
        Scan s = id == null ? null : scans.findById(id).orElse(null);
        if (s == null) throw new ApiException(404, "Scan not found");
        access.project(u, s.projectId);
        return s;
    }

    @PostMapping("/scans") @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> create(@RequestBody ScanIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        List<String> tools = b.scanners() == null || b.scanners().isEmpty() ? new ArrayList<>(List.of("nmap", "nuclei")) : new ArrayList<>(new TreeSet<>(b.scanners()));
        if (!TOOLS.containsAll(tools)) throw new ApiException(422, "Scanners must be among [nmap, nuclei]");
        return service.create(u, req, b.projectId(), b.assetIds(), tools, "assessment");
    }

    @GetMapping("/scans")
    List<Map<String, Object>> list(@RequestParam("project_id") Long pid, @RequestAttribute("user") User u) {
        access.project(u, pid);
        return scans.findTop50ByProjectIdOrderByIdDesc(pid).stream().map(views::scan).collect(Collectors.toList());
    }

    @GetMapping("/scans/{sid}")
    Map<String, Object> get(@PathVariable("sid") Long sid, @RequestAttribute("user") User u) { return views.scan(scanFor(u, sid)); }

    @PostMapping("/scans/{sid}/cancel")
    Map<String, Object> cancel(@PathVariable("sid") Long sid, @RequestAttribute("user") User u, HttpServletRequest req) {
        Scan s = scanFor(u, sid);
        if (JobRunner.DONE.contains(s.status)) throw new ApiException(409, "Scan already " + s.status);
        s.cancelRequested = true;
        List<ScanJob> js = jobs.findByScanIdOrderById(s.id);
        for (ScanJob j : js) if ("queued".equals(j.status)) { j.status = "cancelled"; j.error = "Cancelled by user"; j.finishedAt = Instant.now(); jobs.save(j); }
        if (js.stream().noneMatch(j -> "running".equals(j.status))) { s.status = "cancelled"; s.finishedAt = Instant.now(); }
        s = scans.save(s);   // the worker also skips non-queued jobs and kills running tools when it sees cancelRequested
        access.audit(u, "scan.cancel", s.projectId, "scan", s.id, "", req);
        return views.scan(s);
    }

    @PostMapping("/discovery") @ResponseStatus(HttpStatus.ACCEPTED)
    Map<String, Object> discovery(@RequestBody DiscoveryIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        return service.create(u, req, b.projectId(), b.assetIds(), new ArrayList<>(List.of("discovery")), "discovery");
    }

    @GetMapping("/discovery/{sid}")
    Map<String, Object> getDiscovery(@PathVariable("sid") Long sid, @RequestAttribute("user") User u) {
        Scan s = scanFor(u, sid);
        if (!"discovery".equals(s.kind)) throw new ApiException(404, "Discovery run not found");
        return views.scan(s);
    }
}

// ------------------------------------------------------------------ findings
@RestController @RequestMapping("/findings")
class FindingsController {
    static final List<String> STATUSES = List.of("open", "confirmed", "false_positive", "accepted_risk", "in_progress", "resolved");
    static final List<String> SEVERITIES = List.of("info", "low", "medium", "high", "critical");
    @Autowired FindingRepo findings;
    @Autowired AssetRepo assets;
    @Autowired UserRepo users;
    @Autowired EvidenceRepo evidence;
    @Autowired HistoryRepo history;
    @Autowired Access access;
    @Autowired Views views;
    @Autowired Risk risk;

    @GetMapping
    Map<String, Object> list(@RequestParam("project_id") Long pid, @RequestParam(value = "severity", required = false) String severity,
                             @RequestParam(value = "status", required = false) String status, @RequestParam(value = "asset_id", required = false) Long assetId,
                             @RequestParam(value = "assignee_id", required = false) Long assigneeId, @RequestParam(value = "q", required = false) String q,
                             @RequestParam(value = "sort", defaultValue = "risk") String sort, @RequestParam(value = "limit", defaultValue = "50") int limit,
                             @RequestParam(value = "offset", defaultValue = "0") int offset, @RequestAttribute("user") User u) {
        access.project(u, pid);
        Set<String> sevs = severity == null || severity.isEmpty() ? null : Arrays.stream(severity.split(",")).filter(SEVERITIES::contains).collect(Collectors.toSet());
        Set<String> sts = status == null || status.isEmpty() ? null : Arrays.stream(status.split(",")).filter(STATUSES::contains).collect(Collectors.toSet());
        Map<Long, String> names = assets.findByProjectId(pid).stream().collect(Collectors.toMap(a -> a.id, a -> a.value));
        String needle = q == null ? "" : q.toLowerCase();
        List<Finding> all = findings.findByProjectId(pid).stream()
                .filter(f -> sevs == null || sevs.contains(f.severity)).filter(f -> sts == null || sts.contains(f.status))
                .filter(f -> assetId == null || assetId.equals(f.assetId)).filter(f -> assigneeId == null || assigneeId.equals(f.assigneeId))
                .filter(f -> needle.isEmpty() || f.title.toLowerCase().contains(needle) || names.getOrDefault(f.assetId, "").toLowerCase().contains(needle))
                .sorted("last_seen".equals(sort) ? Comparator.comparing((Finding f) -> f.lastSeen).reversed() : Comparator.comparingDouble((Finding f) -> f.riskScore).reversed().thenComparing(f -> f.id))
                .collect(Collectors.toList());
        int from = Math.min(Math.max(offset, 0), all.size()), to = Math.min(from + Math.min(Math.max(limit, 1), 200), all.size());
        return U.m("total", all.size(), "items", views.findingList(all.subList(from, to), false));
    }

    @GetMapping("/{fid}")
    Map<String, Object> get(@PathVariable("fid") Long fid, @RequestAttribute("user") User u) {
        Finding f = access.finding(u, fid);
        Map<String, Object> d = views.finding(f, true);
        d.put("evidence", evidence.findByFindingIdOrderByIdDesc(f.id).stream().map(e -> U.m("id", e.id, "tool", e.tool, "content", e.content, "at", U.iso(e.createdAt))).collect(Collectors.toList()));
        Map<Long, String> names = users.findByOrgId(u.orgId).stream().collect(Collectors.toMap(x -> x.id, x -> x.name));
        d.put("history", history.findByFindingIdOrderByIdDesc(f.id).stream().map(h -> U.m("old", h.oldStatus, "new", h.newStatus, "by", names.getOrDefault(h.userId, "System"),
                "note", h.note, "at", U.iso(h.createdAt))).collect(Collectors.toList()));
        return d;
    }

    @PatchMapping("/{fid}")
    Map<String, Object> patch(@PathVariable("fid") Long fid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        Finding f = access.finding(u, fid);
        String st = U.str(b.get("status"));
        if (st == null || !STATUSES.contains(st)) throw new ApiException(422, "Status must be one of " + STATUSES);
        if ("accepted_risk".equals(st) && !"admin".equals(u.role)) throw new ApiException(403, "Only administrators can accept risk");
        if (!st.equals(f.status)) {
            FindingStatusHistory h = new FindingStatusHistory();
            h.findingId = f.id; h.oldStatus = f.status; h.newStatus = st; h.userId = u.id; h.note = U.clean(b.get("note"), 500);
            history.save(h);
            String old = f.status;
            f.status = st;
            findings.save(f);
            access.audit(u, "finding.status", f.projectId, "finding", f.id, old + " -> " + st, req);
            risk.recompute(f.projectId);
        }
        return views.finding(findings.findById(fid).orElseThrow(), true);
    }

    @PostMapping("/{fid}/assign")
    Map<String, Object> assign(@PathVariable("fid") Long fid, @RequestBody Map<String, Object> b, @RequestAttribute("user") User u, HttpServletRequest req) {
        Finding f = access.finding(u, fid);
        Long uid = b.get("user_id") instanceof Number n ? n.longValue() : null;
        if (uid != null) {
            User t = users.findById(uid).orElse(null);
            if (t == null || !t.orgId.equals(u.orgId) || !t.active) throw new ApiException(404, "User not found");
        }
        f.assigneeId = uid;
        findings.save(f);
        access.audit(u, "finding.assign", f.projectId, "finding", f.id, "assignee=" + uid, req);
        return views.finding(f, true);
    }
}

// ------------------------------------------------------------------ risk, attack paths, reports
@RestController
class RiskController {
    @Autowired Access access;
    @Autowired Risk risk;
    @Autowired AssetRepo assets;
    @Autowired RiskRepo riskRepo;
    @Autowired PathRepo paths;
    @Autowired Views views;

    @GetMapping("/risk/overview")
    Map<String, Object> overview(@RequestParam("project_id") Long pid, @RequestAttribute("user") User u) {
        access.project(u, pid);
        List<Finding> act = risk.active(pid);
        List<Asset> as = assets.findByProjectId(pid);
        TreeMap<String, Double> byDay = new TreeMap<>();   // last snapshot per day, ordered by date
        for (RiskScore r : riskRepo.findByProjectIdOrderByCreatedAt(pid)) byDay.put(U.iso(r.createdAt).substring(0, 10), r.score);
        List<Map<String, Object>> trend = byDay.entrySet().stream().map(e -> U.m("date", e.getKey(), "score", e.getValue())).collect(Collectors.toList());
        if (trend.size() > 30) trend = trend.subList(trend.size() - 30, trend.size());
        double sc = risk.projectScore(pid);
        Map<String, Object> sev = new LinkedHashMap<>();
        for (String s : List.of("critical", "high", "medium", "low", "info")) sev.put(s, act.stream().filter(f -> f.severity.equals(s)).count());
        Map<String, Object> st = new LinkedHashMap<>();
        for (String s : List.of("active", "inactive", "needs_review")) st.put(s, as.stream().filter(a -> a.status.equals(s)).count());
        return U.m("risk_score", sc, "level", Risk.level(sc), "total_assets", as.size(), "assets_by_status", st,
                "pending_authorization", as.stream().filter(a -> "pending".equals(a.authorizationStatus)).count(), "severity_counts", sev,
                "active_findings", act.size(), "critical_high", act.stream().filter(f -> f.severity.equals("critical") || f.severity.equals("high")).count(),
                "trend", trend, "top_paths", paths.findByProjectIdOrderByRiskScoreDesc(pid).stream().limit(3).map(p -> views.path(p, false)).collect(Collectors.toList()));
    }

    @GetMapping("/risk/top")
    Map<String, Object> top(@RequestParam("project_id") Long pid, @RequestParam(value = "limit", defaultValue = "10") int limit, @RequestAttribute("user") User u) {
        access.project(u, pid);
        int n = Math.min(Math.max(limit, 1), 50);
        Map<Long, Asset> am = assets.findByProjectId(pid).stream().collect(Collectors.toMap(a -> a.id, a -> a));
        List<Map<String, Object>> top = risk.assetRisks(pid).entrySet().stream().sorted((a, b) -> Double.compare(b.getValue().score(), a.getValue().score())).limit(n)
                .map(e -> U.m("id", e.getKey(), "value", am.get(e.getKey()).value, "criticality", am.get(e.getKey()).criticality, "exposure", am.get(e.getKey()).exposure,
                        "risk_score", e.getValue().score(), "counts", e.getValue().counts())).collect(Collectors.toList());
        List<Finding> fs = risk.active(pid).stream().sorted((a, b) -> Double.compare(b.riskScore, a.riskScore)).limit(n).collect(Collectors.toList());
        return U.m("assets", top, "findings", views.findingList(fs, false));
    }
}

@RestController @RequestMapping("/attack-paths")
class PathsController {
    record AnalyzeIn(Long projectId) {}
    @Autowired Access access;
    @Autowired PathRepo paths;
    @Autowired Risk risk;
    @Autowired Views views;

    @GetMapping
    List<Map<String, Object>> list(@RequestParam("project_id") Long pid, @RequestAttribute("user") User u) {
        access.project(u, pid);
        return paths.findByProjectIdOrderByRiskScoreDesc(pid).stream().map(p -> views.path(p, false)).collect(Collectors.toList());
    }

    @PostMapping("/analyze")
    Map<String, Object> analyze(@RequestBody AnalyzeIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        access.project(u, b.projectId());
        risk.recompute(b.projectId());
        int n = paths.findByProjectIdOrderByRiskScoreDesc(b.projectId()).size();
        access.audit(u, "attackpath.analyze", b.projectId(), null, null, n + " paths", req);
        return U.m("paths", n);
    }

    @GetMapping("/{pid}")
    Map<String, Object> get(@PathVariable("pid") Long id, @RequestAttribute("user") User u) {
        AttackPath p = paths.findById(id).orElse(null);
        if (p == null) throw new ApiException(404, "Attack path not found");
        access.project(u, p.projectId);
        return views.path(p, true);
    }
}

@RestController @RequestMapping("/reports")
class ReportsController {
    record ReportIn(Long projectId, String kind) {}
    @Autowired Access access;
    @Autowired ReportRepo reports;
    @Autowired ReportGen gen;

    private Map<String, Object> meta(Report r, boolean content) {
        Map<String, Object> d = U.m("id", r.id, "project_id", r.projectId, "kind", r.kind, "title", r.title, "created_at", U.iso(r.createdAt));
        if (content) d.put("content", r.content);
        return d;
    }
    private Report get(User u, Long id) {
        Report r = id == null ? null : reports.findById(id).orElse(null);
        if (r == null) throw new ApiException(404, "Report not found");
        access.project(u, r.projectId);
        return r;
    }

    @PostMapping @ResponseStatus(HttpStatus.CREATED)
    Map<String, Object> create(@RequestBody ReportIn b, @RequestAttribute("user") User u, HttpServletRequest req) {
        Project p = access.project(u, b.projectId());
        if (!"executive".equals(b.kind()) && !"technical".equals(b.kind())) throw new ApiException(422, "Kind must be executive or technical");
        String[] tc = gen.build(p, b.kind());
        Report r = new Report();
        r.projectId = p.id; r.kind = b.kind(); r.title = tc[0]; r.content = tc[1]; r.createdBy = u.id;
        r = reports.save(r);
        access.audit(u, "report.create", p.id, "report", r.id, b.kind(), req);
        return meta(r, false);
    }

    @GetMapping
    List<Map<String, Object>> list(@RequestParam("project_id") Long pid, @RequestAttribute("user") User u) {
        access.project(u, pid);
        return reports.findByProjectIdOrderByIdDesc(pid).stream().limit(50).map(r -> meta(r, false)).collect(Collectors.toList());
    }

    @GetMapping("/{rid}")
    Map<String, Object> one(@PathVariable("rid") Long rid, @RequestAttribute("user") User u) { return meta(get(u, rid), true); }

    @GetMapping("/{rid}/download")
    ResponseEntity<String> download(@PathVariable("rid") Long rid, @RequestAttribute("user") User u) {
        Report r = get(u, rid);
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML)
                .header("Content-Disposition", "attachment; filename=\"sentinel-report-" + r.id + ".html\"")
                .header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'").body(r.content);
    }
}
