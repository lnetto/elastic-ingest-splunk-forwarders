package co.elastic.s2shttp;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TokenRegistryTests {

    static final String A = "a3f5c2e1-7b4d-4e8f-9c6a-1d2e3f4a5b6c";
    static final String B = "8c1d9b2e-4a7f-4e0b-9d3c-2f6a1b5e7c90";

    @Test
    void namedAndUnnamedFingerprints() {
        TokenRegistry r = new TokenRegistry();
        assertNull(r.match(A), "empty list allows nothing");
        r.set(List.of("dc1-linux=" + RequestInfo.sha256(A).toUpperCase(Locale.ROOT), RequestInfo.sha256(B)));
        assertEquals("dc1-linux", r.match(A));
        assertEquals("", r.match(B));
        assertEquals("dc1-linux", r.nameForHash(RequestInfo.sha256(A)));
        assertNull(r.nameForHash(RequestInfo.sha256(B)));
        assertNull(r.match("11111111-2222-3333-4444-555555555555"));
        assertNull(r.match(RequestInfo.sha256(A)), "presenting the fingerprint itself must not authenticate");
        r.set(List.of(RequestInfo.sha256(B)));
        assertNull(r.match(A), "each update replaces the list");
    }

    @Test
    void rejectsBadEntries() {
        assertThrows(IllegalArgumentException.class, () -> TokenRegistry.validate(List.of("not-a-hash")));
        assertThrows(IllegalArgumentException.class, () -> TokenRegistry.validate(List.of("bad name!=" + RequestInfo.sha256(A))));
    }

    private static String messages(Throwable t) {
        StringBuilder b = new StringBuilder();
        for (; t != null; t = t.getCause()) {
            b.append(t.getMessage()).append('\n');
        }
        return b.toString();
    }

    /** A token put in the setting by mistake, in place of its fingerprint, is not sent back in the error (or logged with it). */
    @Test
    void rejectedEntryIsNamedByPositionNotQuoted() {
        for (String secret : List.of(A, "dc1-linux=" + A, "c2VjcmV0L3Rva2VuK3ZhbHVl==", "bad name!=" + RequestInfo.sha256(A))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> TokenRegistry.validate(List.of(RequestInfo.sha256(B), secret)), secret);
            assertEquals(false, e.getMessage().contains(secret.substring(0, 8)), e.getMessage()); // nor the part before a '='
            assertEquals(false, e.getMessage().contains(secret.substring(secret.length() - 8, secret.length() - 2)), e.getMessage());
            assertEquals(true, e.getMessage().contains("entry 2"), e.getMessage());
        }
    }

    /** The same through Elasticsearch's own handling of PUT _cluster/settings, which quotes the value a settings consumer rejects. */
    @Test
    void clusterSettingsUpdateDoesNotQuoteARejectedToken() {
        // as ClusterSettings, which can't be loaded outside a node
        org.elasticsearch.common.settings.AbstractScopedSettings cs = new org.elasticsearch.common.settings.AbstractScopedSettings(
            org.elasticsearch.common.settings.Settings.EMPTY, java.util.Set.of(S2SHttpSettings.TOKEN_SHA256),
            org.elasticsearch.common.settings.Setting.Property.NodeScope) {};
        cs.addSettingsUpdateConsumer(S2SHttpSettings.TOKEN_SHA256, new TokenRegistry()::set); // as the plugin registers it
        org.elasticsearch.common.settings.Settings update = org.elasticsearch.common.settings.Settings.builder()
            .putList("splunk_forwarders.token_sha256", A).build();
        // what SettingsUpdater runs for the PUT, in its order: validate the settings, then try them on the consumers
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> {
            cs.validate(update, true);
            cs.validateUpdate(update);
        });
        assertEquals(false, messages(e).contains(A), messages(e));
        assertEquals(true, messages(e).contains("entry 1"), messages(e));
    }
}
