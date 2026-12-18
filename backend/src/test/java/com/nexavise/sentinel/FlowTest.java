package com.nexavise.sentinel;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** End-to-end test of the complete workflow and of the security properties the assignment asks for (H2, inline jobs, simulated lab targets). */
@SpringBootTest(properties = {"SENTINEL_SECRET_KEY=test-secret-key-0123456789-abcdefghijklmnop", "sentinel.eager=true",
        "sentinel.seed-demo=false",
        "spring.datasource.url=jdbc:h2:mem:sentinel;MODE=PostgreSQL;DB_CLOSE_DELAY=-1", "spring.datasource.username=sa", "spring.datasource.password="})
@AutoConfigureMockMvc
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class FlowTest {
    static final String PW = "correct-horse-battery";
    static final ObjectMapper M = new ObjectMapper();
    @Autowired MockMvc mvc;
    @Autowired DemoSeeder seeder;
    @Autowired OrgRepo orgs;
    @Autowired UserRepo users;

    @BeforeAll
    void setup() {
        assertTrue(seeder.seed(PW));
        Organization o = new Organization();
        o.name = "Other Org";
        o = orgs.save(o);
        User eve = new User();
        eve.orgId = o.id; eve.email = "eve@other.example"; eve.name = "Eve"; eve.role = "admin"; eve.passwordHash = Pw.hash(PW);
        users.save(eve);
        User mal = new User();
        mal.orgId = o.id; mal.email = "mallory@other.example"; mal.name = "Mallory"; mal.role = "analyst"; mal.passwordHash = Pw.hash(PW);
        users.save(mal);
    }

    JsonNode call(String method, String url, String token, Object body, int expect) throws Exception {
        var rb = request(org.springframework.http.HttpMethod.valueOf(method), url).contentType(MediaType.APPLICATION_JSON);
        if (token != null) rb.header("Authorization", "Bearer " + token);
        if (body != null) rb.content(M.writeValueAsString(body));
        MvcResult r = mvc.perform(rb).andReturn();
        assertEquals(expect, r.getResponse().getStatus(), method + " " + url + " -> " + r.getResponse().getContentAsString());
        String s = r.getResponse().getContentAsString();
        return s.isEmpty() ? null : M.readTree(s);
    }

    String login(String email) throws Exception {
        return call("POST", "/auth/login", null, Map.of("email", email, "password", PW), 200).get("access_token").asText();
    }
    long project(String token) throws Exception {
        return call("GET", "/projects", token, null, 200).get(0).get("id").asLong();
    }

    @Test @Order(1)
    void loginRefreshAndTokenTypes() throws Exception {
        call("POST", "/auth/login", null, Map.of("email", "admin@sentinel.example", "password", "nope-nope-nope"), 401);
        JsonNode ok = call("POST", "/auth/login", null, Map.of("email", "admin@sentinel.example", "password", PW), 200);
        assertEquals("Acme External Perimeter", ok.get("projects").get(0).get("name").asText());
        call("POST", "/auth/refresh", null, Map.of("refresh_token", ok.get("refresh_token").asText()), 200);
        call("POST", "/auth/refresh", null, Map.of("refresh_token", ok.get("access_token").asText()), 401);   // wrong token type
        call("GET", "/assets?project_id=1", null, null, 401);
    }

    @Test @Order(2)
    void pipelineOutputs() throws Exception {
        String t = login("admin@sentinel.example");
        long pid = project(t);
        JsonNode assets = call("GET", "/assets?project_id=" + pid, t, null, 200);
        assertEquals(6, assets.size());
        JsonNode fs = call("GET", "/findings?project_id=" + pid, t, null, 200);
        StringBuilder titles = new StringBuilder();
        fs.get("items").forEach(f -> titles.append(f.get("title").asText()).append('|'));
        assertTrue(titles.toString().contains("Path Traversal") && titles.toString().contains("Redis exposed"));
        JsonNode top = fs.get("items").get(0);
        JsonNode d = call("GET", "/findings/" + top.get("id").asLong(), t, null, 200);
        assertTrue(d.get("risk_score").asDouble() > 70);
        assertTrue(d.get("evidence").size() > 0 && d.get("risk_factors").size() >= 6 && d.get("history").size() > 0);
        JsonNode paths = call("GET", "/attack-paths?project_id=" + pid, t, null, 200);
        assertTrue(paths.size() > 0);
        JsonNode pd = call("GET", "/attack-paths/" + paths.get(0).get("id").asLong(), t, null, 200);
        assertEquals("entry", pd.get("nodes").get(0).get("role").asText());
        assertEquals(pd.get("hops").asInt(), pd.get("edges").size());
        JsonNode ov = call("GET", "/risk/overview?project_id=" + pid, t, null, 200);
        assertTrue(ov.get("risk_score").asDouble() > 0 && ov.get("trend").size() > 1);
        assertTrue(call("GET", "/risk/top?project_id=" + pid, t, null, 200).get("assets").size() > 0);
    }

    @Test @Order(3)
    void dedupOnRescan() throws Exception {
        String t = login("admin@sentinel.example");
        long pid = project(t);
        int before = call("GET", "/findings?project_id=" + pid, t, null, 200).get("total").asInt();
        var ids = new java.util.ArrayList<Long>();
        call("GET", "/assets?project_id=" + pid, t, null, 200).forEach(a -> ids.add(a.get("id").asLong()));
        JsonNode s = call("POST", "/scans", t, Map.of("project_id", pid, "asset_ids", ids, "scanners", java.util.List.of("nmap", "nuclei")), 202);
        assertEquals("completed", s.get("status").asText());
        JsonNode after = call("GET", "/findings?project_id=" + pid, t, null, 200);
        assertEquals(before, after.get("total").asInt());
        int max = 0;
        for (JsonNode f : after.get("items")) max = Math.max(max, f.get("occurrences").asInt());
        assertTrue(max >= 2);
    }

    @Test @Order(4)
    void authorizationGateAndRbac() throws Exception {
        String ta = login("analyst@sentinel.example"), tadm = login("admin@sentinel.example");
        long pid = project(ta);
        JsonNode a = call("POST", "/assets", ta, Map.of("project_id", pid, "value", "new.acme.lab.sentinel.local", "confirm_authorized", true), 201);
        assertEquals("pending", a.get("authorization_status").asText());
        long aid = a.get("id").asLong();
        call("POST", "/scans", ta, Map.of("project_id", pid, "asset_ids", java.util.List.of(aid)), 403);                       // unapproved asset
        call("PATCH", "/assets/" + aid, ta, Map.of("authorization_status", "approved"), 403);                                    // analyst cannot approve
        call("POST", "/assets", ta, Map.of("project_id", pid, "value", "x.example.com"), 422);                                   // must attest
        call("GET", "/admin/users", ta, null, 403);
        call("GET", "/admin/audit-logs", ta, null, 403);
        for (String bad : new String[] {"-oN /tmp/x", "a b", "ftp://x.com", "host/../etc"})
            call("POST", "/assets", ta, Map.of("project_id", pid, "value", bad, "confirm_authorized", true), 422);
        call("PATCH", "/assets/" + aid, tadm, Map.of("authorization_status", "approved"), 200);
        call("POST", "/scans", ta, Map.of("project_id", pid, "asset_ids", java.util.List.of(aid), "scanners", java.util.List.of("nmap")), 202);
        long fid = call("GET", "/findings?project_id=" + pid, ta, null, 200).get("items").get(0).get("id").asLong();
        call("PATCH", "/findings/" + fid, ta, Map.of("status", "accepted_risk"), 403);
        assertEquals("confirmed", call("PATCH", "/findings/" + fid, ta, Map.of("status", "confirmed", "note", "verified"), 200).get("status").asText());
    }

    @Test @Order(5)
    void tenantIsolation() throws Exception {
        String t = login("admin@sentinel.example"), eve = login("eve@other.example");
        long pid = project(t);
        long fid = call("GET", "/findings?project_id=" + pid, t, null, 200).get("items").get(0).get("id").asLong();
        long aid = call("GET", "/assets?project_id=" + pid, t, null, 200).get(0).get("id").asLong();
        for (String url : new String[] {"/projects/" + pid, "/assets?project_id=" + pid, "/findings?project_id=" + pid, "/findings/" + fid, "/assets/" + aid,
                "/risk/overview?project_id=" + pid, "/attack-paths?project_id=" + pid, "/scans?project_id=" + pid})
            call("GET", url, eve, null, 404);
        call("POST", "/scans", eve, Map.of("project_id", pid, "asset_ids", java.util.List.of(aid)), 404);
        call("PATCH", "/findings/" + fid, eve, Map.of("status", "resolved"), 404);
        call("POST", "/reports", eve, Map.of("project_id", pid, "kind", "technical"), 404);
    }

    @Test @Order(6)
    void reportsAndAudit() throws Exception {
        String t = login("admin@sentinel.example");
        long pid = project(t);
        for (String kind : new String[] {"executive", "technical"}) {
            long id = call("POST", "/reports", t, Map.of("project_id", pid, "kind", kind), 201).get("id").asLong();
            String body = call("GET", "/reports/" + id, t, null, 200).get("content").asText();
            assertTrue(body.contains("Overall risk") && !body.contains("<script"));
        }
        var actions = new java.util.HashSet<String>();
        call("GET", "/admin/audit-logs", t, null, 200).forEach(a -> actions.add(a.get("action").asText()));
        assertTrue(actions.containsAll(java.util.List.of("auth.login", "auth.login_failed", "asset.create", "finding.status", "report.create", "assessment.start")));
    }

    @Test @Order(7)
    void loginThrottle() throws Exception {
        for (int i = 0; i < 5; i++) call("POST", "/auth/login", null, Map.of("email", "mallory@other.example", "password", "wrong-wrong-1"), 401);
        call("POST", "/auth/login", null, Map.of("email", "mallory@other.example", "password", PW), 429);
    }

    @Test @Order(8)
    void parsersSanitise() {
        assertEquals("ab", U.clean("a\u0001b\u0000", 10));
        assertThrows(ToolError.class, () -> Scanners.parseNmap("<!DOCTYPE x [<!ENTITY a \"b\">]><nmaprun>&a;</nmaprun>"));   // XXE / entity expansion rejected
        assertEquals(6379, Scanners.parseNmap("<nmaprun><host><ports><port protocol=\"tcp\" portid=\"6379\"><state state=\"open\"/><service name=\"redis\"/></port></ports></host></nmaprun>").get(0).port());
        assertThrows(ToolError.class, () -> Scanners.validateHost("-oN"));
        assertEquals("info", U.sev("bogus"));
    }
}
