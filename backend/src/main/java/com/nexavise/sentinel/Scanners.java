package com.nexavise.sentinel;

import com.fasterxml.jackson.core.type.TypeReference;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

record SvcD(int port, String protocol, String service, String product, String version, Map<String, Object> http) {}

/**
 * Scanner adapters. These run ONLY in the worker process/container (the API image never calls them except via the job queue).
 * Safety: argument lists (never a shell), validated targets, non-destructive nuclei tags, hard timeout, cancel support.
 */
@Component
class Scanners {
    static final Pattern HOST = Pattern.compile("^[a-z0-9]([a-z0-9.\\-]{0,250}[a-z0-9])?$");
    static final int[] COMMON = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 3000, 3306, 3389, 5432, 5900, 6379, 8000, 8008, 8080, 8443, 9200, 11211, 27017};
    static final int[] EXTRA = {81, 2375, 2376, 5000, 5601, 5985, 5986, 7001, 8009, 8081, 8088, 8888, 9000, 9090, 9092, 15672};
    static final Set<Integer> HTTP_PORTS = Set.of(80, 443, 3000, 8000, 8008, 8080, 8443, 9200);

    static { System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true"); }   // probing self-signed assets only

    record Disc(String ip, Map<String, Object> dns, List<SvcD> services) {}
    record NmapOut(String raw, List<SvcD> services) {}
    record NucleiOut(String raw, List<Map<String, Object>> items) {}

    @Autowired Cfg cfg;
    private final Map<String, Object> lab;
    private volatile HttpClient insecure;

    Scanners() throws IOException {
        try (InputStream in = new ClassPathResource("lab.json").getInputStream()) {
            lab = U.M.readValue(in, new TypeReference<LinkedHashMap<String, Object>>() {});
        }
    }

    static boolean isLab(String h) { return h != null && h.toLowerCase().endsWith(".lab.sentinel.local"); }

    static String validateHost(String h) {
        String x = h == null ? "" : h.trim().toLowerCase();
        if (!HOST.matcher(x).matches() || x.startsWith("-")) throw new ToolError("Refusing unsafe target '" + x + "'");   // also blocks option injection
        return x;
    }

    static String nmapPorts() {
        TreeSet<Integer> p = new TreeSet<>(Normalizer.EXPOSED.keySet());   // nmap's default top-1000 omits Redis (6379)
        for (int x : COMMON) p.add(x);
        for (int x : EXTRA) p.add(x);
        StringBuilder b = new StringBuilder();
        for (int x : p) b.append(b.length() == 0 ? "" : ",").append(x);
        return b.toString();
    }

    static boolean onPath(String tool) {
        String path = System.getenv("PATH");
        if (path == null) return false;
        for (String d : path.split(File.pathSeparator)) if (new File(d, tool).canExecute()) return true;
        return false;
    }

    // ------------------------------------------------------------ process runner
    String runCmd(List<String> args, BooleanSupplier cancelled) {
        if (!onPath(args.get(0))) throw new ToolError(args.get(0) + " is not installed in this worker");
        try {
            Process p = new ProcessBuilder(args).start();                         // no shell: args are passed as an array
            ExecutorService io = Executors.newFixedThreadPool(2);
            Future<String> out = io.submit(() -> readAll(p.getInputStream()));
            Future<String> err = io.submit(() -> readAll(p.getErrorStream()));
            long t0 = System.currentTimeMillis();
            try {
                while (!p.waitFor(1, TimeUnit.SECONDS)) {
                    if (cancelled.getAsBoolean()) { p.destroyForcibly(); throw new ToolAborted("cancelled"); }
                    if (System.currentTimeMillis() - t0 > cfg.scanTimeout * 1000L) { p.destroyForcibly(); throw new ToolError(args.get(0) + " timed out after " + cfg.scanTimeout + "s"); }
                }
                String o = out.get(10, TimeUnit.SECONDS), e = err.get(10, TimeUnit.SECONDS);
                if (p.exitValue() != 0) throw new ToolError(args.get(0) + " exited " + p.exitValue() + ": " + e.substring(0, Math.min(300, e.length())));
                return o;
            } finally { io.shutdownNow(); }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ToolAborted("interrupted");
        } catch (ExecutionException | TimeoutException | IOException e) {
            throw new ToolError(args.get(0) + " failed: " + e.getMessage());
        }
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        long max = 20L * 1024 * 1024;   // cap captured output at 20 MB
        while ((n = in.read(buf)) > 0) if (b.size() < max) b.write(buf, 0, n);
        return b.toString(StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------ lab (simulated) targets
    @SuppressWarnings("unchecked")
    private List<SvcD> labServices(String host) {
        List<SvcD> out = new ArrayList<>();
        Map<String, Object> f = U.asMap(lab.get(host));
        for (Object o : U.asList(f.get("services"))) {
            Map<String, Object> s = U.asMap(o);
            Map<String, Object> http = s.get("http") == null ? null : U.asMap(s.get("http"));
            out.add(new SvcD(((Number) s.get("port")).intValue(), U.str(s.get("protocol")), U.str(s.get("service")), U.str(s.get("product")), U.str(s.get("version")), http));
        }
        return out;
    }

    // ------------------------------------------------------------ discovery (built in, non-intrusive)
    Disc discover(String rawHost, BooleanSupplier cancelled) {
        String host = validateHost(rawHost);
        if (isLab(host)) {
            Map<String, Object> f = U.asMap(lab.get(host));
            return f.isEmpty() ? new Disc(null, new LinkedHashMap<>(), List.of()) : new Disc(U.str(f.get("ip")), U.asMap(f.get("dns")), labServices(host));
        }
        Map<String, Object> dns = new LinkedHashMap<>();
        String ip;
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            List<String> a = new ArrayList<>(), aaaa = new ArrayList<>();
            for (InetAddress x : all) (x.getAddress().length == 4 ? a : aaaa).add(x.getHostAddress());
            Collections.sort(a); Collections.sort(aaaa);
            dns.put("A", a); dns.put("AAAA", aaaa);
            ip = !a.isEmpty() ? a.get(0) : (!aaaa.isEmpty() ? aaaa.get(0) : null);
            if (ip != null) {
                String ptr = InetAddress.getByName(ip).getCanonicalHostName();
                if (!ptr.equals(ip)) dns.put("PTR", List.of(ptr));
            }
        } catch (IOException e) {
            return new Disc(null, new LinkedHashMap<>(), List.of());
        }
        if (ip == null) return new Disc(null, dns, List.of());
        final String target = ip;
        ExecutorService ex = Executors.newFixedThreadPool(16);
        List<Integer> open = new ArrayList<>();
        try {
            Map<Integer, Future<Boolean>> fs = new LinkedHashMap<>();
            for (int p : COMMON) fs.put(p, ex.submit(() -> tcpOpen(target, p)));
            for (Map.Entry<Integer, Future<Boolean>> e : fs.entrySet()) if (e.getValue().get()) open.add(e.getKey());
        } catch (InterruptedException | ExecutionException e) {
            Thread.currentThread().interrupt();
        } finally { ex.shutdownNow(); }
        List<SvcD> services = new ArrayList<>();
        for (int p : open) {
            if (cancelled.getAsBoolean()) throw new ToolAborted("cancelled");
            String svc = null; Map<String, Object> http = null;
            if (HTTP_PORTS.contains(p)) {
                http = httpProbe(host, p);
                if (http != null) svc = U.str(http.get("service"));
            }
            services.add(new SvcD(p, "tcp", svc, null, null, http));
        }
        return new Disc(ip, dns, services);
    }

    private static boolean tcpOpen(String ip, int port) {
        try (Socket s = new Socket()) { s.connect(new InetSocketAddress(ip, port), 1000); return true; } catch (IOException e) { return false; }
    }

    private HttpClient client() {
        if (insecure == null) {
            try {
                TrustManager[] tm = {new X509TrustManager() {
                    public void checkClientTrusted(X509Certificate[] c, String a) {}
                    public void checkServerTrusted(X509Certificate[] c, String a) {}
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }};
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, tm, new SecureRandom());
                insecure = HttpClient.newBuilder().sslContext(ctx).connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build();
            } catch (Exception e) { throw new IllegalStateException(e); }
        }
        return insecure;
    }

    private Map<String, Object> httpProbe(String host, int port) {
        String[] schemes = (port == 443 || port == 8443) ? new String[] {"https"} : new String[] {"http", "https"};
        for (String sc : schemes) {
            String url = sc + "://" + host + ":" + port + "/";
            try {
                HttpRequest rq = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5))
                        .header("User-Agent", "NexaviseSentinel/1.0 (authorised assessment)").GET().build();
                HttpResponse<InputStream> r = client().send(rq, HttpResponse.BodyHandlers.ofInputStream());
                byte[] head = r.body().readNBytes(20000);
                r.body().close();
                Matcher m = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(new String(head, StandardCharsets.UTF_8));
                String title = m.find() ? m.group(1).trim() : "";
                return U.m("service", sc, "url", url, "status", r.statusCode(), "server", r.headers().firstValue("server").orElse(null),
                        "powered", r.headers().firstValue("x-powered-by").orElse(null), "title", title.length() > 200 ? title.substring(0, 200) : title);
            } catch (IOException | IllegalArgumentException e) {
                // try next scheme
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        return null;
    }

    // ------------------------------------------------------------ nmap
    NmapOut runNmap(String rawHost, BooleanSupplier cancelled) {
        String host = validateHost(rawHost);
        if (isLab(host)) return new NmapOut("[simulated lab target - nmap output not generated]", labServices(host));
        String xml = runCmd(List.of("nmap", "-Pn", "-sT", "-sV", "--version-light", "-T3", "-p", nmapPorts(), "--open", "-oX", "-", host), cancelled);
        return new NmapOut(xml, parseNmap(xml));
    }

    static List<SvcD> parseNmap(String xml) {
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);   // no XXE / entity expansion
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setXIncludeAware(false);
            f.setExpandEntityReferences(false);
            Document d = f.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            List<SvcD> out = new ArrayList<>();
            NodeList ports = d.getElementsByTagName("port");
            for (int i = 0; i < ports.getLength(); i++) {
                Element p = (Element) ports.item(i);
                NodeList st = p.getElementsByTagName("state");
                if (st.getLength() == 0 || !"open".equals(((Element) st.item(0)).getAttribute("state"))) continue;
                NodeList sv = p.getElementsByTagName("service");
                Element s = sv.getLength() == 0 ? null : (Element) sv.item(0);
                out.add(new SvcD(Integer.parseInt(p.getAttribute("portid")), U.clean(p.getAttribute("protocol").isEmpty() ? "tcp" : p.getAttribute("protocol"), 8),
                        s == null ? null : blank(U.clean(s.getAttribute("name"), 120)), s == null ? null : blank(U.clean(s.getAttribute("product"), 120)),
                        s == null ? null : blank(U.clean(s.getAttribute("version"), 120)), null));
            }
            return out;
        } catch (Exception e) {
            throw new ToolError("Could not parse nmap output: " + U.clean(e.getMessage(), 200));
        }
    }
    private static String blank(String s) { return s.isEmpty() ? null : s; }

    // ------------------------------------------------------------ nuclei
    NucleiOut runNuclei(String rawHost, List<String> urls, BooleanSupplier cancelled) {
        String host = validateHost(rawHost);
        if (isLab(host)) {
            Object n = U.asMap(lab.get(host)).get("nuclei");
            List<Map<String, Object>> items = new ArrayList<>();
            for (Object o : U.asList(n)) items.add(U.asMap(o));
            return new NucleiOut("[simulated lab target - nuclei output not generated]", items);
        }
        List<String> args = new ArrayList<>(List.of("nuclei", "-jsonl", "-silent", "-nc", "-disable-update-check", "-timeout", "5", "-rl", "50",
                "-etags", "dos,fuzz,intrusive,bruteforce"));   // non-destructive templates only
        List<String> candidates = urls.isEmpty() ? List.of("https://" + host) : urls;
        for (String u : candidates) {
            URI uri;
            try { uri = URI.create(u); } catch (IllegalArgumentException e) { continue; }
            if (uri.getHost() != null && ("http".equals(uri.getScheme()) || "https".equals(uri.getScheme())) && host.equals(validateHost(uri.getHost()))) {   // stay on this asset
                args.add("-u"); args.add(u);
            }
        }
        String out = runCmd(args, cancelled);
        List<Map<String, Object>> items = new ArrayList<>();
        for (String line : out.split("\n")) {
            line = line.trim();
            if (line.startsWith("{")) {
                try { items.add(U.M.readValue(line, new TypeReference<LinkedHashMap<String, Object>>() {})); } catch (IOException e) { /* skip bad line */ }
            }
        }
        return new NucleiOut(out, items);
    }
}
