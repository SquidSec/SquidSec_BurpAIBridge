package com.squidsec.burp.bridge;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AbsoluteProxyRequestTest {

    @Test
    void rewriteUsesAbsoluteForm() {
        String raw = "GET /login HTTP/1.1\r\nHost: app.example\r\n\r\n";
        String out = AbsoluteProxyRequest.rewriteRaw("GET", "https://app.example/login", raw);
        assertTrue(out.startsWith("GET https://app.example/login HTTP/1.1"));
        assertTrue(out.contains("Host: app.example"));
    }

    @Test
    void http443BecomesHttpsWithoutPort() {
        String url = AbsoluteProxyRequest.canonicalUrl("http://example.com:443/login", "example.com", 443, false, "/login");
        assertEquals("https://example.com/login", url);
        String out = AbsoluteProxyRequest.rewriteRaw("GET", url, "GET /login HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        assertTrue(out.startsWith("GET https://example.com/login HTTP/1.1"));
    }

    @Test
    void connectUsesHostPort() {
        String c = ProxyTunnel.connectRequest("example.com:443");
        assertTrue(c.startsWith("CONNECT example.com:443 HTTP/1.1"));
        String raw = ProxyTunnel.forceClose("GET / HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "example.com");
        assertTrue(raw.contains("Host: example.com\r\n"));
        assertTrue(raw.contains("Connection: close"));
        assertTrue(!raw.contains(":443"));
    }

    @Test
    void parsesDnsA() {
        byte[] q = ProxyTunnel.dnsQuery("example.com");
        assertTrue(q.length > 12);
        byte[] msg = new byte[] {
            0x12, 0x34, (byte) 0x81, (byte) 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
            7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
            (byte) 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 20, 22, 23
        };
        assertEquals("104.20.22.23", ProxyTunnel.parseA(msg));
    }

    @Test
    void rewriteKeepsBody() {
        String raw = "POST /x HTTP/1.1\r\nHost: h\r\n\r\nname=1";
        String out = AbsoluteProxyRequest.rewriteRaw("POST", "http://h/x", raw);
        assertTrue(out.startsWith("POST http://h/x HTTP/1.1"));
        assertTrue(out.endsWith("name=1"));
    }
}
