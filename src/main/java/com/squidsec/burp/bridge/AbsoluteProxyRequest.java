package com.squidsec.burp.bridge;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.net.URI;

/**
 * Rewrites a target request so Burp's HTTP engine delivers it to the local
 * proxy listener (absolute-form request line). That puts the exchange in
 * Proxy History and the saved project.
 */
public final class AbsoluteProxyRequest {

    private AbsoluteProxyRequest() {}

    public static String rewriteRaw(String method, String targetUrl, String originalRaw) {
        String raw = originalRaw == null ? "" : originalRaw;
        if (raw.startsWith("\uFEFF")) {
            raw = raw.substring(1);
        }
        raw = raw.replace("\r\n", "\n").replace("\n", "\r\n");
        int firstNl = raw.indexOf("\r\n");
        String requestLine = firstNl >= 0 ? raw.substring(0, firstNl) : raw;
        String rest = firstNl >= 0 ? raw.substring(firstNl) : "\r\n\r\n";
        String version = "HTTP/1.1";
        int lastSp = requestLine.lastIndexOf(' ');
        if (lastSp > 0 && requestLine.substring(lastSp + 1).startsWith("HTTP/")) {
            version = requestLine.substring(lastSp + 1);
        }
        String m = method == null || method.isBlank() ? "GET" : method;
        String url = targetUrl == null ? "/" : targetUrl;
        return m + " " + url + " " + version + rest;
    }

    /**
     * Burp {@code HttpRequest.url()} often returns {@code http://host:443/...} for a TLS
     * service. The proxy uses that absolute-form line as the real target, so the exchange
     * goes out as cleartext HTTP on 443. Rebuild from the service instead.
     */
    public static String canonicalUrl(String reportedUrl, String host, int port, boolean secure, String path) {
        String scheme = null;
        String query = null;
        if (reportedUrl != null && reportedUrl.contains("://")) {
            try {
                URI u = URI.create(reportedUrl);
                scheme = u.getScheme();
                if (host == null || host.isBlank()) {
                    host = u.getHost();
                }
                if (port <= 0 || (u.getPort() == 443 && port != 443)) {
                    port = u.getPort();
                }
                query = u.getRawQuery();
                if (path == null || path.isBlank()) {
                    String p = u.getRawPath();
                    path = p == null || p.isBlank() ? "/" : p;
                }
            } catch (Exception ignored) {
            }
        }
        if (host != null) {
            int colon = host.lastIndexOf(':');
            if (colon > 0 && host.indexOf(':') == colon && !host.startsWith("[")) {
                String tail = host.substring(colon + 1);
                boolean digits = !tail.isEmpty();
                for (int i = 0; i < tail.length(); i++) {
                    if (!Character.isDigit(tail.charAt(i))) {
                        digits = false;
                        break;
                    }
                }
                if (digits) {
                    if (port <= 0) {
                        port = Integer.parseInt(tail);
                    }
                    host = host.substring(0, colon);
                }
            }
        }
        // http://host:443 is the broken form. TLS on 443 must be https without the port.
        if (secure || port == 443 || "https".equalsIgnoreCase(scheme)) {
            secure = true;
        }
        if (host == null || host.isBlank()) {
            host = "localhost";
        }
        if (port <= 0) {
            port = secure ? 443 : 80;
        }
        if (path == null || path.isBlank()) {
            path = "/";
        }
        if (!path.startsWith("/")) {
            path = "/" + path;
        }
        if (query != null && !query.isBlank() && !path.contains("?")) {
            path = path + "?" + query;
        }
        boolean omit = (secure && port == 443) || (!secure && port == 80);
        return (secure ? "https" : "http") + "://" + host + (omit ? "" : ":" + port) + path;
    }

    public static HttpRequest wrap(HttpRequest req, String proxyHost, int proxyPort) {
        String raw = MessageCodec.requestRaw(req, true, Integer.MAX_VALUE);
        HttpService svc = req.httpService();
        boolean secure = svc != null && svc.secure();
        int port = svc == null ? -1 : svc.port();
        String host = svc == null ? null : svc.host();
        String path = null;
        try {
            path = req.path();
        } catch (Exception ignored) {
        }
        String reported = null;
        try {
            reported = req.url();
        } catch (Exception ignored) {
        }
        String url = canonicalUrl(reported, host, port, secure, path);
        String rewritten = rewriteRaw(req.method(), url, raw);
        HttpService proxy = HttpService.httpService(proxyHost, proxyPort, false);
        return HttpRequest.httpRequest(proxy, rewritten);
    }
}
