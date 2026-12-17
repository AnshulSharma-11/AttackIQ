package com.nexavise.sentinel;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.stereotype.Component;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

// ------------------------------------------------------------------ helpers
final class U {
    static final ObjectMapper M = new ObjectMapper();
    private static final Pattern CTRL = Pattern.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]");

    static String json(Object o) {
        try { return M.writeValueAsString(o); } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static List<Object> list(String s) {
        try { return s == null || s.isBlank() ? new ArrayList<>() : M.readValue(s, new TypeReference<List<Object>>() {}); }
        catch (Exception e) { return new ArrayList<>(); }
    }
    static Map<String, Object> map(String s) {
        try { return s == null || s.isBlank() ? new LinkedHashMap<>() : M.readValue(s, new TypeReference<LinkedHashMap<String, Object>>() {}); }
        catch (Exception e) { return new LinkedHashMap<>(); }
    }
    @SuppressWarnings("unchecked")
    static Map<String, Object> asMap(Object o) { return o instanceof Map ? (Map<String, Object>) o : new HashMap<>(); }
    @SuppressWarnings("unchecked")
    static List<Object> asList(Object o) { return o instanceof List ? (List<Object>) o : new ArrayList<>(); }

    /** Strip control characters and cap length (defence in depth; output is only ever rendered as text). */
    static String clean(Object v, int n) {
        String s = v == null ? "" : String.valueOf(v);
        s = CTRL.matcher(s).replaceAll("");
        return s.length() > n ? s.substring(0, n) : s;
    }
    static String str(Object v) { return v == null ? null : String.valueOf(v); }
    static Double dbl(Object o) {
        if (o instanceof Number n) return n.doubleValue();
        try { return o == null ? null : Double.parseDouble(String.valueOf(o)); } catch (NumberFormatException e) { return null; }
    }
    static List<String> strs(Object o, int maxLen, int maxItems) {
        List<String> out = new ArrayList<>();
        if (o instanceof String s) { for (String p : s.split(",")) out.add(clean(p.trim(), maxLen)); }
        else for (Object x : asList(o)) out.add(clean(x, maxLen));
        return out.size() > maxItems ? new ArrayList<>(out.subList(0, maxItems)) : out;
    }
    static String sev(Object v) {
        String s = v == null ? "" : String.valueOf(v).toLowerCase();
        return switch (s) {
            case "low", "medium", "high", "critical" -> s;
            default -> "info";   // unknown / informational -> info (whitelist)
        };
    }
    static String sha(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder b = new StringBuilder();
            for (byte x : d) b.append(String.format("%02x", x));
            return b.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static String iso(Instant i) { return i == null ? null : i.toString(); }
    static LinkedHashMap<String, Object> m(Object... kv) {
        LinkedHashMap<String, Object> r = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) r.put((String) kv[i], kv[i + 1]);
        return r;
    }
}

class ApiException extends RuntimeException {
    final int status;
    ApiException(int status, String msg) { super(msg); this.status = status; }
}
class ToolError extends RuntimeException { ToolError(String m) { super(m); } }
class ToolAborted extends RuntimeException { ToolAborted(String m) { super(m); } }

@RestControllerAdvice
class Errors {
    private static final Logger log = LoggerFactory.getLogger(Errors.class);
    @ExceptionHandler(ApiException.class)
    ResponseEntity<Map<String, Object>> api(ApiException e) { return ResponseEntity.status(e.status).body(U.m("detail", e.getMessage())); }
    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) { return ResponseEntity.status(422).body(U.m("detail", "Malformed request body")); }
    @ExceptionHandler(Exception.class)
    ResponseEntity<Map<String, Object>> other(Exception e) {
        if (e instanceof ErrorResponse er) {   // Spring's own 400/404/405 etc.
            String d = er.getBody().getDetail();
            int code = er.getStatusCode().value();
            return ResponseEntity.status(code == 400 ? 422 : code).body(U.m("detail", d == null ? "Request error" : d));
        }
        log.error("Unhandled error", e);
        return ResponseEntity.status(500).body(U.m("detail", "Internal server error"));
    }
}

// ------------------------------------------------------------------ configuration & auth
@Component
class Cfg {
    final String secret, cors, bootEmail, bootPw, demoPw;
    final int accessMinutes, refreshDays, scanTimeout, workerThreads;
    final boolean eager, seedDemo;

    Cfg(@Value("${sentinel.secret-key}") String secret, @Value("${sentinel.access-minutes}") int accessMinutes,
        @Value("${sentinel.refresh-days}") int refreshDays, @Value("${sentinel.scan-timeout}") int scanTimeout,
        @Value("${sentinel.eager}") boolean eager, @Value("${sentinel.cors-origins}") String cors,
        @Value("${sentinel.bootstrap-admin-email}") String bootEmail, @Value("${sentinel.bootstrap-admin-password}") String bootPw,
        @Value("${sentinel.seed-demo}") boolean seedDemo, @Value("${sentinel.demo-password}") String demoPw,
        @Value("${sentinel.worker-threads}") int workerThreads) {
        this.secret = secret; this.accessMinutes = accessMinutes; this.refreshDays = refreshDays; this.scanTimeout = scanTimeout;
        this.eager = eager; this.cors = cors; this.bootEmail = bootEmail; this.bootPw = bootPw; this.seedDemo = seedDemo;
        this.demoPw = demoPw; this.workerThreads = workerThreads;
    }

    @PostConstruct
    void check() {
        if (secret == null || secret.length() < 32) throw new IllegalStateException("SENTINEL_SECRET_KEY must be at least 32 characters");
    }
}

@Component
class Jwt {
    private final SecretKey key;
    Jwt(Cfg cfg) { this.key = Keys.hmacShaKeyFor(cfg.secret.getBytes(StandardCharsets.UTF_8)); }

    String make(long userId, String typ, Duration ttl) {
        Instant n = Instant.now();
        return Jwts.builder().subject(String.valueOf(userId)).claim("typ", typ)
                .issuedAt(Date.from(n)).expiration(Date.from(n.plus(ttl))).signWith(key).compact();
    }
    long decode(String token, String typ) {
        try {
            Claims c = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
            if (!typ.equals(c.get("typ", String.class))) throw new JwtException("wrong token type");   // access vs refresh
            return Long.parseLong(c.getSubject());
        } catch (JwtException | IllegalArgumentException e) {
            throw new ApiException(401, "Invalid or expired token");
        }
    }
}

@Component
class AuthInterceptor implements HandlerInterceptor {
    @Autowired Jwt jwt;
    @Autowired UserRepo users;

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
        if ("OPTIONS".equals(req.getMethod())) return true;
        String p = req.getRequestURI();
        if (p.equals("/auth/login") || p.equals("/auth/refresh") || p.equals("/health") || p.equals("/error")
                || p.startsWith("/v3/api-docs") || p.startsWith("/swagger-ui") || p.startsWith("/docs")) return true;
        String h = req.getHeader("Authorization");
        if (h == null || !h.startsWith("Bearer ")) throw new ApiException(401, "Not authenticated");
        User u = users.findById(jwt.decode(h.substring(7), "access")).orElse(null);
        if (u == null || !u.active) throw new ApiException(401, "Account disabled or not found");
        req.setAttribute("user", u);
        return true;
    }
}

@Component
class WebConfig implements WebMvcConfigurer {
    @Autowired AuthInterceptor auth;
    @Autowired Cfg cfg;
    @Override public void addInterceptors(InterceptorRegistry r) { r.addInterceptor(auth); }
    @Override public void addCorsMappings(CorsRegistry r) {
        r.addMapping("/**").allowedOrigins(Arrays.stream(cfg.cors.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toArray(String[]::new))
                .allowedMethods("GET", "POST", "PATCH", "DELETE", "OPTIONS").allowedHeaders("Authorization", "Content-Type");
    }
}

@Component
class HeadersFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("Cache-Control", "no-store");
        chain.doFilter(req, res);
    }
}

/** Tenant isolation, role checks and audit logging. */
@Component
class Access {
    @Autowired ProjectRepo projects;
    @Autowired AssetRepo assets;
    @Autowired FindingRepo findings;
    @Autowired AuditRepo audits;

    /** A project outside the caller's organisation looks like it does not exist (404, never 403). */
    Project project(User u, Long id) {
        Project p = id == null ? null : projects.findById(id).orElse(null);
        if (p == null || !p.orgId.equals(u.orgId)) throw new ApiException(404, "Project not found");
        return p;
    }
    Asset asset(User u, Long id) {
        Asset a = id == null ? null : assets.findById(id).orElse(null);
        if (a == null) throw new ApiException(404, "Asset not found");
        project(u, a.projectId);
        return a;
    }
    Finding finding(User u, Long id) {
        Finding f = id == null ? null : findings.findById(id).orElse(null);
        if (f == null) throw new ApiException(404, "Finding not found");
        project(u, f.projectId);
        return f;
    }
    void admin(User u) { if (!"admin".equals(u.role)) throw new ApiException(403, "Administrator role required"); }

    void log(Long orgId, Long userId, String email, String action, Long projectId, String targetType, Long targetId, String detail, String ip) {
        AuditLog a = new AuditLog();
        a.orgId = orgId; a.userId = userId; a.userEmail = email; a.action = action; a.projectId = projectId;
        a.targetType = targetType; a.targetId = targetId; a.detail = U.clean(detail, 1000); a.ipAddress = ip;
        audits.save(a);
    }
    void audit(User u, String action, Long projectId, String targetType, Long targetId, String detail, HttpServletRequest req) {
        log(u.orgId, u.id, u.email, action, projectId, targetType, targetId, detail, req == null ? null : req.getRemoteAddr());
    }
}

/** Parses and validates what a user typed as an asset (domain, hostname, IP or http(s) URL). */
final class Targets {
    private static final Pattern HOST = Pattern.compile("^[a-z0-9]([a-z0-9.\\-]{0,250}[a-z0-9])?$");
    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");

    record Parsed(String value, String type, String hostname, String ip) {}

    static Parsed parse(String raw) {
        String v = raw == null ? "" : raw.trim().toLowerCase();
        if (v.isEmpty() || v.length() > 300 || v.chars().anyMatch(Character::isWhitespace) || v.startsWith("-"))
            throw new ApiException(422, "Enter a domain, hostname, IP address or http(s) URL");
        String type = null, host = v;
        if (v.contains("://")) {
            URI u;
            try { u = URI.create(v); } catch (IllegalArgumentException e) { throw new ApiException(422, "That does not look like a valid URL"); }
            if (u.getHost() == null || !(("http".equals(u.getScheme())) || "https".equals(u.getScheme())))
                throw new ApiException(422, "Only http:// and https:// URLs are supported");
            host = u.getHost(); type = "url"; v = v.replaceAll("/+$", "");
        } else if (v.contains("/")) {
            throw new ApiException(422, "Paths are only allowed in full URLs (https://host/path)");
        }
        String bare = host.replace("[", "").replace("]", "");
        java.util.regex.Matcher m = IPV4.matcher(bare);
        if (m.matches()) {
            for (int i = 1; i <= 4; i++) if (Integer.parseInt(m.group(i)) > 255) throw new ApiException(422, "That does not look like a valid IP address");
            return new Parsed(v, type != null ? type : "ip", null, bare);
        }
        if (bare.contains(":") && bare.matches("^[0-9a-f:]+$")) return new Parsed(v, type != null ? type : "ip", null, bare);
        if (!HOST.matcher(host).matches()) throw new ApiException(422, "That does not look like a valid hostname");
        long dots = host.chars().filter(c -> c == '.').count();
        return new Parsed(v, type != null ? type : (dots == 1 ? "domain" : "hostname"), host, null);
    }
}
