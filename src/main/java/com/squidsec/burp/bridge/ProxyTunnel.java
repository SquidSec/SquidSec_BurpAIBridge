package com.squidsec.burp.bridge;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

/**
 * Sends a request through the local Burp proxy listener.
 *
 * Absolute-form {@code GET https://host/} on the cleartext listener is stored as
 * {@code http://host:443} (secure=false). Burp then fails the connection and
 * reports "Unknown host". HTTPS has to be a CONNECT tunnel so the history
 * service is actually TLS.
 */
public final class ProxyTunnel {

    private ProxyTunnel() {}

    public static String connectRequest(String authority) {
        return connectRequest(authority, authority);
    }

    public static String connectRequest(String authority, String hostHeader) {
        String host = hostHeader == null || hostHeader.isBlank() ? authority : hostHeader;
        return "CONNECT " + authority + " HTTP/1.1\r\nHost: " + host + "\r\nProxy-Connection: keep-alive\r\n\r\n";
    }

    public static byte[] exchange(
            String proxyHost, int proxyPort, String host, int port, boolean https, String originRequest)
            throws IOException {
        String raw = forceClose(originRequest, host);
        try (Socket sock = new Socket()) {
            sock.connect(new java.net.InetSocketAddress(proxyHost, proxyPort), 10_000);
            sock.setSoTimeout(30_000);
            if (!https) {
                sock.getOutputStream().write(absoluteHttp(raw, host, port).getBytes(StandardCharsets.ISO_8859_1));
                sock.getOutputStream().flush();
                return readHttp(sock.getInputStream());
            }
            // Burp's own resolver often fails ("Unknown host") even when the JVM can resolve.
            // CONNECT the IPv4 address so the proxy does not have to look the name up.
            String ip = ipv4(host);
            String authority = (ip != null ? ip : host) + ":" + port;
            String hostHeader = host + ":" + port;
            OutputStream out = sock.getOutputStream();
            out.write(connectRequest(authority, hostHeader).getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            byte[] connectResp = readHttp(sock.getInputStream());
            String status = new String(connectResp, 0, Math.min(connectResp.length, 64), StandardCharsets.ISO_8859_1);
            String connectText = new String(connectResp, StandardCharsets.ISO_8859_1);
            if (!status.contains(" 200") || isUnknownHost(connectText)) {
                if (ip != null && authority.startsWith(host)) {
                    return exchangeIp(proxyHost, proxyPort, ip, port, host, raw);
                }
                throw new IOException("Proxy CONNECT failed: " + status.trim());
            }
            SSLSocket ssl = tls(sock, host, port);
            ssl.getOutputStream().write(raw.getBytes(StandardCharsets.ISO_8859_1));
            ssl.getOutputStream().flush();
            byte[] body = readHttp(ssl.getInputStream());
            String text = new String(body, StandardCharsets.ISO_8859_1);
            if (isUnknownHost(text) && ip != null && authority.startsWith(host)) {
                return exchangeIp(proxyHost, proxyPort, ip, port, host, raw);
            }
            return body;
        }
    }

    private static byte[] exchangeIp(
            String proxyHost, int proxyPort, String ip, int port, String host, String raw) throws IOException {
        try (Socket sock = new Socket()) {
            sock.connect(new java.net.InetSocketAddress(proxyHost, proxyPort), 10_000);
            sock.setSoTimeout(30_000);
            OutputStream out = sock.getOutputStream();
            out.write(connectRequest(ip + ":" + port, host + ":" + port).getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            byte[] connectResp = readHttp(sock.getInputStream());
            String status = new String(connectResp, 0, Math.min(connectResp.length, 64), StandardCharsets.ISO_8859_1);
            if (!status.contains(" 200")) {
                throw new IOException("Proxy CONNECT to " + ip + " failed: " + status.trim());
            }
            SSLSocket ssl = tls(sock, host, port);
            ssl.getOutputStream().write(raw.getBytes(StandardCharsets.ISO_8859_1));
            ssl.getOutputStream().flush();
            return readHttp(ssl.getInputStream());
        }
    }

    public static boolean isProxyError(String text) {
        return isUnknownHost(text) || (text != null && text.toLowerCase(java.util.Locale.ROOT).contains("handshake_failure"));
    }

    /** TLS straight to the resolved address with the real hostname as SNI. */
    public static byte[] fetchDirect(String host, int port, boolean https, String originRequest) throws IOException {
        String raw = forceClose(originRequest, host);
        String ip = ipv4(host);
        String connectHost = ip != null ? ip : host;
        try (Socket tcp = new Socket()) {
            tcp.connect(new java.net.InetSocketAddress(connectHost, port), 10_000);
            tcp.setSoTimeout(30_000);
            if (!https) {
                tcp.getOutputStream().write(raw.getBytes(StandardCharsets.ISO_8859_1));
                tcp.getOutputStream().flush();
                return readHttp(tcp.getInputStream());
            }
            SSLSocket ssl = tls(tcp, host, port);
            ssl.getOutputStream().write(raw.getBytes(StandardCharsets.ISO_8859_1));
            ssl.getOutputStream().flush();
            return readHttp(ssl.getInputStream());
        }
    }

    static boolean isUnknownHost(String text) {
        if (text == null) {
            return false;
        }
        String flat = text.replace("&#32;", " ").replace("&#58;", ":").replace("&#46;", ".").toLowerCase(java.util.Locale.ROOT);
        return flat.contains("unknown host");
    }

    static String ipv4(String host) {
        if (host == null || host.isBlank()) {
            return null;
        }
        if (host.chars().allMatch(ch -> Character.isDigit(ch) || ch == '.')) {
            return host;
        }
        try {
            for (InetAddress addr : InetAddress.getAllByName(host)) {
                if (addr instanceof java.net.Inet4Address) {
                    return addr.getHostAddress();
                }
            }
        } catch (Exception ignored) {
        }
        for (String resolver : new String[] {"1.1.1.1", "8.8.8.8"}) {
            String ip = dnsA(host, resolver);
            if (ip != null) {
                return ip;
            }
        }
        String doh = dohA(host);
        if (doh != null) {
            return doh;
        }
        return null;
    }

    static String dohA(String host) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {TRUST_ALL}, new SecureRandom());
            try (Socket tcp = new Socket()) {
                tcp.connect(new java.net.InetSocketAddress("1.1.1.1", 443), 5000);
                SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(tcp, "cloudflare-dns.com", 443, true);
                ssl.setSoTimeout(5000);
                ssl.startHandshake();
                String req = "GET /dns-query?name="
                        + host
                        + "&type=A HTTP/1.1\r\nHost: cloudflare-dns.com\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n";
                ssl.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
                ssl.getOutputStream().flush();
                String text = new String(readHttp(ssl.getInputStream()), StandardCharsets.UTF_8);
                int body = text.indexOf("\r\n\r\n");
                String json = body >= 0 ? text.substring(body + 4) : text;
                int type = json.indexOf("\"type\":1");
                int data = json.indexOf("\"data\":\"");
                if (data < 0) {
                    return null;
                }
                int start = data + 8;
                int end = json.indexOf('"', start);
                if (end <= start) {
                    return null;
                }
                String ip = json.substring(start, end);
                if (type >= 0 && ip.chars().allMatch(ch -> Character.isDigit(ch) || ch == '.')) {
                    return ip;
                }
                return ip.chars().allMatch(ch -> Character.isDigit(ch) || ch == '.') ? ip : null;
            }
        } catch (Exception ignored) {
            return null;
        }
    }

    static byte[] dnsQuery(String host) {
        ByteArrayOutputStream q = new ByteArrayOutputStream();
        q.write(0x12);
        q.write(0x34);
        q.write(0x01);
        q.write(0x00);
        q.write(0x00);
        q.write(0x01);
        q.write(0);
        q.write(0);
        q.write(0);
        q.write(0);
        q.write(0);
        q.write(0);
        for (String label : host.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            q.write(b.length);
            q.writeBytes(b);
        }
        q.write(0);
        q.write(0);
        q.write(1);
        q.write(0);
        q.write(1);
        return q.toByteArray();
    }

    static String parseA(byte[] msg) {
        if (msg == null || msg.length < 12) {
            return null;
        }
        int qd = ((msg[4] & 0xff) << 8) | (msg[5] & 0xff);
        int an = ((msg[6] & 0xff) << 8) | (msg[7] & 0xff);
        int i = 12;
        for (int n = 0; n < qd && i < msg.length; n++) {
            while (i < msg.length && msg[i] != 0) {
                int len = msg[i] & 0xff;
                if ((len & 0xc0) == 0xc0) {
                    i += 2;
                    break;
                }
                i += 1 + len;
            }
            if (i < msg.length && msg[i] == 0) {
                i++;
            }
            i += 4;
        }
        for (int n = 0; n < an && i + 12 <= msg.length; n++) {
            if ((msg[i] & 0xc0) == 0xc0) {
                i += 2;
            } else {
                while (i < msg.length && msg[i] != 0) {
                    i += 1 + (msg[i] & 0xff);
                }
                i++;
            }
            if (i + 10 > msg.length) {
                return null;
            }
            int type = ((msg[i] & 0xff) << 8) | (msg[i + 1] & 0xff);
            int rdlen = ((msg[i + 8] & 0xff) << 8) | (msg[i + 9] & 0xff);
            i += 10;
            if (type == 1 && rdlen == 4 && i + 4 <= msg.length) {
                return (msg[i] & 0xff) + "." + (msg[i + 1] & 0xff) + "." + (msg[i + 2] & 0xff) + "." + (msg[i + 3] & 0xff);
            }
            i += rdlen;
        }
        return null;
    }

    private static String dnsA(String host, String resolver) {
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.setSoTimeout(3000);
            byte[] q = dnsQuery(host);
            DatagramPacket out = new DatagramPacket(q, q.length, InetAddress.getByName(resolver), 53);
            sock.send(out);
            byte[] buf = new byte[512];
            DatagramPacket in = new DatagramPacket(buf, buf.length);
            sock.receive(in);
            byte[] msg = new byte[in.getLength()];
            System.arraycopy(buf, 0, msg, 0, in.getLength());
            return parseA(msg);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static SSLSocket tls(Socket sock, String host, int port) throws IOException {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {TRUST_ALL}, new SecureRandom());
            SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(sock, host, port, true);
            ssl.setSoTimeout(30_000);
            ssl.startHandshake();
            return ssl;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("TLS to proxy failed: " + e.getMessage(), e);
        }
    }

    static String forceClose(String raw, String host) {
        String normalized = raw == null ? "" : raw.replace("\r\n", "\n").replace("\n", "\r\n");
        int split = normalized.indexOf("\r\n\r\n");
        String head = split >= 0 ? normalized.substring(0, split) : normalized;
        String rest = split >= 0 ? normalized.substring(split) : "\r\n\r\n";
        StringBuilder sb = new StringBuilder();
        boolean hostSet = false;
        boolean closeSet = false;
        String[] lines = head.split("\r\n");
        for (int i = 0; i < lines.length; i++) {
            if (i > 0 && lines[i].toLowerCase(java.util.Locale.ROOT).startsWith("host:")) {
                sb.append("Host: ").append(host).append("\r\n");
                hostSet = true;
                continue;
            }
            if (lines[i].toLowerCase(java.util.Locale.ROOT).startsWith("connection:")) {
                sb.append("Connection: close\r\n");
                closeSet = true;
                continue;
            }
            if (lines[i].toLowerCase(java.util.Locale.ROOT).startsWith("proxy-connection:")) {
                continue;
            }
            sb.append(lines[i]).append("\r\n");
        }
        if (!hostSet) {
            sb.append("Host: ").append(host).append("\r\n");
        }
        if (!closeSet) {
            sb.append("Connection: close\r\n");
        }
        if (!rest.startsWith("\r\n")) {
            rest = "\r\n" + rest;
        }
        return sb + rest;
    }

    private static String absoluteHttp(String raw, String host, int port) {
        boolean omit = port == 80;
        String url = "http://" + host + (omit ? "" : ":" + port) + "/";
        int sp = raw.indexOf(' ');
        int sp2 = raw.indexOf(' ', sp + 1);
        if (sp > 0 && sp2 > sp) {
            String path = raw.substring(sp + 1, sp2);
            if (!path.contains("://")) {
                url = "http://" + host + (omit ? "" : ":" + port) + (path.startsWith("/") ? path : "/" + path);
            }
        }
        return AbsoluteProxyRequest.rewriteRaw(raw.substring(0, Math.max(sp, 0)), url, raw);
    }

    static byte[] readHttp(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] tmp = new byte[8192];
        int n;
        while ((n = in.read(tmp)) >= 0) {
            if (n == 0) {
                continue;
            }
            buf.write(tmp, 0, n);
            if (complete(buf.toByteArray())) {
                break;
            }
        }
        return buf.toByteArray();
    }

    private static boolean complete(byte[] data) {
        String head = new String(data, 0, Math.min(data.length, 8192), StandardCharsets.ISO_8859_1);
        int idx = head.indexOf("\r\n\r\n");
        if (idx < 0) {
            return false;
        }
        int headerEnd = idx + 4;
        String headers = head.substring(0, idx).toLowerCase(java.util.Locale.ROOT);
        if (headers.startsWith("http/") && headers.contains(" 200") && headers.contains("connection established")) {
            return true;
        }
        int cl = contentLength(headers);
        if (cl >= 0) {
            return data.length >= headerEnd + cl;
        }
        if (headers.contains("transfer-encoding: chunked")) {
            return head.contains("\r\n0\r\n\r\n") || new String(data, StandardCharsets.ISO_8859_1).contains("\r\n0\r\n\r\n");
        }
        return false;
    }

    private static int contentLength(String headersLower) {
        int i = headersLower.indexOf("content-length:");
        if (i < 0) {
            return -1;
        }
        int start = i + "content-length:".length();
        int end = headersLower.indexOf("\r\n", start);
        if (end < 0) {
            end = headersLower.length();
        }
        try {
            return Integer.parseInt(headersLower.substring(start, end).trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static final X509TrustManager TRUST_ALL = new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };
}
