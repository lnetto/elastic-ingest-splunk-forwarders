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

    static final String SHA_A = RequestInfo.sha256(A);
    static final String SHA_B = RequestInfo.sha256(B);

    /** A token can be limited to some destinations; one without a scope can still write anywhere. */
    @Test
    void scopedEntries() {
        TokenRegistry r = new TokenRegistry();
        r.set(List.of("web=" + SHA_A + ":logs-splunk.s2s-web*|logs-splunk.s2s-db", SHA_B));
        TokenRegistry.Entry a = r.entry(A);
        assertEquals("web", a.name());
        assertEquals(List.of("logs-splunk.s2s-web*", "logs-splunk.s2s-db"), a.scope());
        assertEquals(true, a.allows("logs-splunk.s2s-web"));
        assertEquals(true, a.allows("logs-splunk.s2s-web_prod"));
        assertEquals(true, a.allows("logs-splunk.s2s-db"));
        assertEquals(false, a.allows("logs-splunk.s2s-db2"));
        assertEquals(false, a.allows("logs-splunk.s2s-default"));
        assertEquals(false, a.allows("metrics-splunk.s2s-web"));
        assertEquals("web", r.match(A));
        assertEquals("web", r.nameForHash(SHA_A));
        // as before 0.9.5: no scope, anywhere
        TokenRegistry.Entry b = r.entry(B);
        assertEquals("", b.name());
        assertEquals(List.of(), b.scope());
        assertEquals(true, b.allows("logs-anything-else"));
        // unnamed and scoped; a name may itself hold a ':'
        r.set(List.of(SHA_A.toUpperCase(Locale.ROOT) + ":*-splunk.s2s-*", "dc:1=" + SHA_B + ":logs-*"));
        assertEquals("", r.match(A));
        assertEquals(true, r.entry(A).allows("metrics-splunk.s2s-default"));
        assertEquals(false, r.entry(A).allows("logs-other-default"));
        assertEquals("dc:1", r.match(B));
        assertEquals(List.of("logs-*"), r.entry(B).scope());
        assertNull(r.entry("11111111-2222-3333-4444-555555555555"));
        assertNull(r.entry(null));
        assertNull(r.entry(""));
    }

    /** The scope survives the forms a list setting is given in: a JSON or YAML list, and one comma-separated string. */
    @Test
    void scopedEntriesInAListSetting() {
        List<String> entries = List.of("web=" + SHA_A + ":logs-splunk.s2s-web*|logs-splunk.s2s-db", SHA_B);
        assertEquals(entries, S2SHttpSettings.TOKEN_SHA256.get(
            org.elasticsearch.common.settings.Settings.builder().putList("splunk_forwarders.token_sha256", entries).build()));
        assertEquals(entries, S2SHttpSettings.TOKEN_SHA256.get(
            org.elasticsearch.common.settings.Settings.builder().put("splunk_forwarders.token_sha256", String.join(",", entries)).build()));
    }

    @Test
    void rejectsBadScopes() {
        for (String scope : List.of("", "|", "logs-a|", "|logs-a", "logs a", "Logs-A", "logs-a,logs-b", "logs-a:logs-b", "logs/a", "a".repeat(256),
            "a" + "|a".repeat(TokenRegistry.MAX_SCOPE_PATTERNS))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> TokenRegistry.validate(List.of(SHA_B, "web=" + SHA_A + ":" + scope)), scope);
            assertEquals(true, e.getMessage().contains("scope of entry 2"), e.getMessage());
        }
        TokenRegistry.validate(List.of(SHA_A + ":" + "a" + "|a".repeat(TokenRegistry.MAX_SCOPE_PATTERNS - 1)));
        TokenRegistry.validate(List.of(SHA_A + ":*", " web = " + SHA_A + " : logs-a "));
    }

    /** A rejected scoped entry is named by its position too, whichever part is wrong: none of it is sent back. */
    @Test
    void rejectedScopedEntryIsNamedByPositionNotQuoted() {
        for (String entry : List.of(A + ":logs-splunk.s2s-web", "web=" + A + ":logs-splunk.s2s-web", SHA_A + ":Sup3rSecretT0ken", "web=" + SHA_A + ":" + A + " x",
            "my:" + A, A + ":" + B)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> TokenRegistry.validate(List.of(SHA_B, entry)), entry);
            for (String part : List.of(A, B, SHA_A, "Sup3rSecretT0ken", "logs-splunk.s2s-web", A.substring(0, 8), A.substring(24))) {
                assertEquals(false, e.getMessage().contains(part), e.getMessage());
            }
            assertEquals(true, e.getMessage().contains("entry 2"), e.getMessage());
        }
    }

    /** The fingerprints are not shown by the settings APIs, and can still be changed without a restart. */
    @Test
    void settingIsFilteredAndStillDynamic() {
        assertEquals(true, S2SHttpSettings.TOKEN_SHA256.isFiltered());
        assertEquals(true, S2SHttpSettings.TOKEN_SHA256.isDynamic());
        assertEquals(true, S2SHttpSettings.TOKEN_SHA256.hasNodeScope());
        // what the nodes and cluster settings APIs apply to what they return
        org.elasticsearch.common.settings.Settings shown = new org.elasticsearch.common.settings.SettingsFilter(
            List.of(S2SHttpSettings.TOKEN_SHA256.getKey())).filter(org.elasticsearch.common.settings.Settings.builder()
                .putList("splunk_forwarders.token_sha256", "web=" + SHA_A + ":logs-*").put("splunk_forwarders.metadata", "full").build());
        assertEquals(java.util.Set.of("splunk_forwarders.metadata"), shown.keySet());
        // a dynamic update still reaches the registry
        org.elasticsearch.common.settings.AbstractScopedSettings cs = new org.elasticsearch.common.settings.AbstractScopedSettings(
            org.elasticsearch.common.settings.Settings.EMPTY, java.util.Set.of(S2SHttpSettings.TOKEN_SHA256),
            org.elasticsearch.common.settings.Setting.Property.NodeScope) {};
        TokenRegistry r = new TokenRegistry();
        cs.addSettingsUpdateConsumer(S2SHttpSettings.TOKEN_SHA256, r::set);
        cs.applySettings(org.elasticsearch.common.settings.Settings.builder().putList("splunk_forwarders.token_sha256", "web=" + SHA_A + ":logs-*").build());
        assertEquals(List.of("logs-*"), r.entry(A).scope());
    }
}
