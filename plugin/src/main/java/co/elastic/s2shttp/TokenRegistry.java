package co.elastic.s2shttp;

import org.elasticsearch.common.regex.Regex;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Allowed forwarder tokens, from {@code splunk_forwarders.token_sha256}: SHA-256 fingerprints, optionally
 * named ({@code name=<sha256>}) and optionally limited to some destinations
 * ({@code <sha256>:<pattern>[|<pattern>...]}). The name becomes {@code splunk.token_name} on every event
 * that token sends.
 */
final class TokenRegistry {

    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_.:@-]{1,128}");
    /** A destination pattern: the characters of a data stream name, and '*' for any run of them. */
    private static final Pattern SCOPE = Pattern.compile("[a-z0-9_.+*-]{1,255}");
    static final int MAX_SCOPE_PATTERNS = 32;

    /**
     * One allowed token. {@code name}: "" when unnamed. {@code scope}: the destinations it may write to,
     * as wildcard patterns; empty means any.
     */
    record Entry(String name, List<String> scope) {
        /** Whether the token may write to this index or data stream ({@link S2SIndexer#resolveTarget}). */
        boolean allows(String destination) {
            return scope.isEmpty() || Regex.simpleMatch(scope, destination);
        }
    }

    private record Allowed(byte[] sha256, Entry entry) {}

    private volatile List<Allowed> allowed = List.of();

    void set(List<String> entries) {
        validate(entries);
        Map<String, Allowed> m = new LinkedHashMap<>();
        for (String e : entries) {
            String[] p = split(e);
            String sha = p[1].toLowerCase(Locale.ROOT);
            List<String> scope = p[2] == null ? List.of() : List.of(p[2].split("\\|"));
            m.put(sha, new Allowed(sha.getBytes(StandardCharsets.US_ASCII), new Entry(p[0], scope)));
        }
        allowed = List.copyOf(m.values());
    }

    /**
     * Rejects a bad PUT _cluster/settings up front. The entry is named by its position, never quoted: a
     * token put here by mistake, in place of its fingerprint, must not come back in the response or the log.
     */
    static void validate(List<String> entries) {
        for (int i = 0; i < entries.size(); i++) {
            String[] p;
            try {
                p = split(entries.get(i));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("splunk_forwarders.token_sha256: the name of entry " + (i + 1) + " must match " + NAME.pattern());
            }
            if (SHA256.matcher(p[1].toLowerCase(Locale.ROOT)).matches() == false) {
                throw new IllegalArgumentException("splunk_forwarders.token_sha256: entry " + (i + 1) + " is not a SHA-256 hex digest "
                    + "(64 hex characters, optionally name=<digest>, optionally <digest>:<pattern>|<pattern>)");
            }
            if (p[2] != null) {
                String[] patterns = p[2].split("\\|", -1);
                boolean ok = patterns.length <= MAX_SCOPE_PATTERNS;
                for (String pattern : patterns) {
                    ok &= SCOPE.matcher(pattern).matches();
                }
                if (ok == false) {
                    throw new IllegalArgumentException("splunk_forwarders.token_sha256: the scope of entry " + (i + 1) + " must be 1 to "
                        + MAX_SCOPE_PATTERNS + " index or data stream name patterns separated by '|', each matching " + SCOPE.pattern());
                }
            }
        }
    }

    /** "name=value:scope", "name=value", "value:scope" or "value" -> {name or "", value, scope or null}. */
    private static String[] split(String entry) {
        String e = entry.trim();
        String name = "";
        int eq = e.indexOf('=');
        if (eq > 0) {
            name = e.substring(0, eq).trim();
            if (NAME.matcher(name).matches() == false) {
                throw new IllegalArgumentException("splunk_forwarders token name must match " + NAME.pattern());
            }
            e = e.substring(eq + 1).trim();
        }
        int colon = e.indexOf(':');
        if (colon < 0) {
            return new String[] { name, e, null };
        }
        return new String[] { name, e.substring(0, colon).trim(), e.substring(colon + 1).trim() };
    }

    /** Name of the matching token ("" if unnamed), or null if the token is not allowed. */
    String match(String token) {
        Entry e = entry(token);
        return e == null ? null : e.name();
    }

    /** The matching token's entry, or null if the token is not allowed. */
    Entry entry(String token) {
        return token == null || token.isEmpty() ? null : forHash(RequestInfo.sha256(token));
    }

    /** Name for an already-computed fingerprint, or null. */
    String nameForHash(String sha256) {
        Entry e = sha256 == null ? null : forHash(sha256);
        return e == null || e.name().isEmpty() ? null : e.name();
    }

    /**
     * Every fingerprint is compared, each in constant time: how long a refusal takes says nothing about
     * the fingerprints in the list.
     */
    private Entry forHash(String sha256) {
        byte[] presented = sha256.getBytes(StandardCharsets.US_ASCII);
        Entry found = null;
        for (Allowed a : allowed) {
            if (MessageDigest.isEqual(a.sha256(), presented)) {
                found = a.entry();
            }
        }
        return found;
    }
}
