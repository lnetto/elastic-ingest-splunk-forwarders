package co.elastic.s2shttp;

import org.elasticsearch.common.settings.Settings;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TrustedProxiesTests {

    private static TrustedProxies proxies(String... entries) {
        TrustedProxies p = new TrustedProxies();
        p.set(List.of(entries));
        return p;
    }

    /** The default: anyone can write the header, so it says nothing and the peer is where the request came from. */
    @Test
    void headerIsIgnoredWithoutTrustedProxies() {
        TrustedProxies none = proxies();
        assertEquals(List.of(), S2SHttpSettings.TRUSTED_PROXIES.get(Settings.EMPTY));
        assertEquals("10.0.0.2", none.clientAddress("203.0.113.10", "10.0.0.2"));
        assertEquals("10.0.0.2", none.clientAddress("1.2.3.4, 203.0.113.10", "10.0.0.2"));
        assertEquals("10.0.0.2", none.clientAddress(null, "10.0.0.2"));
        assertEquals("", none.clientAddress("203.0.113.10", null));
    }

    /** Nor from a peer that isn't one of the proxies, when there are some. */
    @Test
    void headerIsIgnoredFromAnyoneElse() {
        TrustedProxies p = proxies("10.0.0.0/24");
        assertEquals("198.51.100.7", p.clientAddress("203.0.113.10", "198.51.100.7"));
        assertEquals("10.0.1.1", p.clientAddress("203.0.113.10", "10.0.1.1"));
        assertEquals("", p.clientAddress("203.0.113.10", null));
    }

    @Test
    void rightMostEntryThatIsNotAProxy() {
        TrustedProxies p = proxies("10.0.0.0/24", "192.0.2.5", "2001:db8:ffff::/48");
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10", "10.0.0.2"));
        // what is left of it came from the client
        assertEquals("203.0.113.10", p.clientAddress("1.2.3.4, 203.0.113.10", "10.0.0.2"));
        // a chain of proxies: theirs are skipped
        assertEquals("203.0.113.10", p.clientAddress("1.2.3.4, 203.0.113.10, 192.0.2.5, 10.0.0.9", "10.0.0.2"));
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10,2001:db8:ffff::1", "10.0.0.2"));
        assertEquals("192.0.2.6", p.clientAddress("203.0.113.10, 192.0.2.6", "10.0.0.2"), "an address, not a block");
        // every entry a proxy: the peer
        assertEquals("10.0.0.2", p.clientAddress("10.0.0.9, 192.0.2.5", "10.0.0.2"));
        // with a port, and IPv6
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10:", "10.0.0.2"));
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10:51234", "10.0.0.2"));
        assertEquals("2001:db8::1", p.clientAddress("2001:db8::1", "10.0.0.2"));
        assertEquals("2001:db8::1", p.clientAddress("[2001:db8::1]:51234, [2001:db8:ffff::2]:443", "10.0.0.2"));
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10", "2001:db8:ffff:0:1::1"), "an IPv6 proxy");
        assertEquals("203.0.113.10", p.clientAddress("203.0.113.10", "::ffff:10.0.0.2"), "an IPv4 proxy written as IPv6");
    }

    /** network.forwarded_ip is an ip field: whatever is in the header, the answer is an address, and nothing throws. */
    @Test
    void malformedEntriesNeverThrowAndAreNeverReturned() {
        TrustedProxies p = proxies("10.0.0.0/8", "::/0");
        for (String xff : List.of("unknown", "", " ", ",", ",,,", "203.0.113.10, fwd01.corp", "203.0.113.10, unknown, 10.0.0.9", "[", "[]", "[]:1",
            "]:[", ":", "::::", ":80", "1.2.3.4:80:90", "999.1.1.1", "1.2.3", "fe80::1%eth0", "10.0.0.1/8", "\u0000", "a".repeat(20_000),
            "1.2.3.4\r\nX-Evil: 1", "203.0.113.10 10.0.0.1", "0x7f.1", "١.٢.٣.٤")) {
            assertEquals("10.0.0.2", p.clientAddress(xff, "10.0.0.2"), xff);
        }
        // an entry that isn't an address ends the search: what is left of it is not believed
        assertEquals("10.0.0.2", p.clientAddress("203.0.113.10, unknown", "10.0.0.2"));
        // a peer that isn't an address is no proxy
        assertEquals("not-an-ip", p.clientAddress("203.0.113.10", "not-an-ip"));
        assertFalse(p.contains(null));
        assertFalse(p.contains(""));
        assertFalse(p.contains("example.com"));
    }

    @Test
    void blocks() {
        TrustedProxies p = proxies("10.1.2.0/23", "192.0.2.5", "2001:db8::/33");
        assertTrue(p.contains("10.1.2.0"));
        assertTrue(p.contains("10.1.3.255"));
        assertFalse(p.contains("10.1.4.0"));
        assertFalse(p.contains("10.1.1.255"));
        assertTrue(p.contains("192.0.2.5"));
        assertFalse(p.contains("192.0.2.4"));
        assertTrue(p.contains("2001:db8:7fff::1"));
        assertFalse(p.contains("2001:db8:8000::1"));
        assertTrue(proxies("0.0.0.0/0").contains("203.0.113.10"));
        assertFalse(proxies("0.0.0.0/0").contains("2001:db8::1"), "IPv4 only");
        assertTrue(proxies("::/0").contains("2001:db8::1"));
        assertTrue(proxies(" 10.0.0.1 ").contains("10.0.0.1"));
    }

    @Test
    void validatedWhenSet() {
        for (String bad : List.of("proxy.example.com", "10.0.0.0/33", "10.0.0.0/", "10.0.0/8", "", "10.0.0.1-10.0.0.9", "2001:db8::/129", "*")) {
            assertThrows(IllegalArgumentException.class, () -> TrustedProxies.validate(List.of("10.0.0.1", bad)), bad);
            assertThrows(IllegalArgumentException.class,
                () -> S2SHttpSettings.TRUSTED_PROXIES.get(Settings.builder().putList("splunk_forwarders.trusted_proxies", "10.0.0.1", bad).build()), bad);
        }
        TrustedProxies.validate(List.of("10.0.0.1", "10.0.0.0/8", "2001:db8::1", "2001:db8::/32", "::1"));
        assertTrue(S2SHttpSettings.TRUSTED_PROXIES.isDynamic());
        assertTrue(S2SHttpSettings.TRUSTED_PROXIES.hasNodeScope());
        assertTrue(S2SHttpSettings.all().contains(S2SHttpSettings.TRUSTED_PROXIES));
    }

    /** splunk.request.x_forwarded_for too: recorded only when a trusted proxy sent it. The header itself stays with the other headers. */
    @Test
    void requestRecordsTheChainOnlyFromATrustedProxy() {
        byte[] body = new S2SBodies().meta(0).events(1, "x").body();
        Map<String, String> headers = Map.of("X-Forwarded-For", "203.0.113.10");
        S2SService svc = new S2SService(Settings.EMPTY, null, null);
        RequestInfo r = svc.decode(body, "10.0.0.2", "10.0.0.2", headers).get(0).request();
        assertNull(r.xForwardedFor());
        assertEquals("203.0.113.10", r.headers().get("x-forwarded-for"));
        assertEquals("10.0.0.2", r.remoteAddress());

        svc = new S2SService(Settings.builder().putList("splunk_forwarders.trusted_proxies", "10.0.0.0/8").build(), null, null);
        assertEquals("203.0.113.10", svc.decode(body, "203.0.113.10", "10.0.0.2", headers).get(0).request().xForwardedFor());
        assertNull(svc.decode(body, "198.51.100.7", "198.51.100.7", headers).get(0).request().xForwardedFor());
        // as a settings update does
        svc.proxies.set(List.of());
        assertNull(svc.decode(body, "10.0.0.2", "10.0.0.2", headers).get(0).request().xForwardedFor());
    }
}
