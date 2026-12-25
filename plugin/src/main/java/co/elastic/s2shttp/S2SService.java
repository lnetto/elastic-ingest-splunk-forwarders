package co.elastic.s2shttp;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.elasticsearch.common.bytes.BytesArray;
import org.elasticsearch.common.bytes.BytesReference;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.node.Node;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongPredicate;

/** Token check, decoding and event assembly behind the REST endpoint. */
final class S2SService {

    private static final Logger logger = LogManager.getLogger(S2SService.class);

    static final String S2S_PATH = "/services/collector/s2s";
    /** Manual check for this plugin; the HEC plugin (splunk-hec) owns /services/collector/health. */
    static final String HEALTH_PATH = "/services/collector/s2s/health";

    /** HEC-style answer the forwarder understands. */
    record Outcome(int status, int code, String text) {
        String json() {
            return "{\"text\":\"" + text + "\",\"code\":" + code + "}";
        }
    }

    static final Outcome SUCCESS = new Outcome(200, 0, "Success");
    static final Outcome BUSY = new Outcome(503, 9, "Server is busy");
    static final Outcome NO_TOKEN = new Outcome(401, 2, "Token is required");
    static final Outcome BAD_TOKEN = new Outcome(403, 4, "Invalid token");
    static final Outcome HEALTHY = new Outcome(200, 17, "HEC is healthy");

    /** Indented lines continue the previous event (stack traces). */
    static final String CONTINUATION = "^[ \\t]";
    static final int MAX_EVENT_BYTES = 1024 * 1024;
    static final int MAX_ERROR_BODY_BYTES = 10 * 1024 * 1024;

    /**
     * Lets a warning through once a minute, as the indexer's key warnings are: a sender, or a cluster in
     * trouble, can cause one with every request.
     */
    static final class Throttle {
        private final AtomicLong last = new AtomicLong();

        boolean ready(long now) {
            long l = last.get();
            return now - l > 60_000 && last.compareAndSet(l, now);
        }
    }

    private final Throttle undecodableWarning = new Throttle();
    private final Throttle outOfScopeWarning = new Throttle();
    /** Events dropped as out of their token's scope since the last warning about them. */
    private final AtomicLong outOfScope = new AtomicLong();

    final S2SIndexer indexer;
    final MemoryGuard memory;
    final TokenRegistry tokens = new TokenRegistry();
    final TrustedProxies proxies = new TrustedProxies();
    private final String nodeName;

    S2SService(Settings settings, S2SIndexer indexer, MemoryGuard memory) {
        this.indexer = indexer;
        this.memory = memory;
        this.nodeName = Node.NODE_NAME_SETTING.get(settings);
        tokens.set(S2SHttpSettings.TOKEN_SHA256.get(settings));
        proxies.set(S2SHttpSettings.TRUSTED_PROXIES.get(settings));
    }

    /** Null = accepted. An empty allow list rejects everything. */
    Outcome checkToken(String authorization) {
        return authorize(authorization).denied();
    }

    /** The answer to a request that is refused, or the token it is accepted with. */
    record Access(Outcome denied, TokenRegistry.Entry token) {}

    /**
     * The token check. The entry is the one to use for the whole request ({@link #inScope}): the list can
     * change while the request is decoded.
     */
    Access authorize(String authorization) {
        if (authorization == null || authorization.isBlank()) {
            return new Access(NO_TOKEN, null);
        }
        TokenRegistry.Entry entry = tokens.entry(token(authorization));
        return new Access(entry == null ? BAD_TOKEN : null, entry);
    }

    /**
     * The events this token may send: those whose destination ({@link S2SIndexer#resolveTarget}) is in its
     * scope. The others are dropped, as an event Elasticsearch rejects is: the forwarder is still answered
     * 200 for the batch, because refused, it would resend the same batch forever and nothing behind it,
     * in scope or not, would arrive. Counted, and warned about once a minute.
     */
    List<EventAssembler.Doc> inScope(List<EventAssembler.Doc> docs, TokenRegistry.Entry token, String remote) {
        if (token.scope().isEmpty()) {
            return docs;
        }
        List<EventAssembler.Doc> allowed = new ArrayList<>(docs.size());
        String refused = null;
        for (EventAssembler.Doc d : docs) {
            String destination = indexer.resolveTarget(d);
            if (token.allows(destination)) {
                allowed.add(d);
            } else if (refused == null) {
                refused = destination;
            }
        }
        if (refused != null) {
            outOfScope.addAndGet(docs.size() - allowed.size());
            if (outOfScopeWarning.ready(System.currentTimeMillis())) {
                // the destination is made of the event's index and sourcetype, which the sender writes
                logger.warn("splunk_forwarders: dropped {} events outside the scope of their token since the last such warning; the latest {} of {} "
                    + "in a request from {} with {}, first for [{}]; logged once a minute", outOfScope.getAndSet(0), docs.size() - allowed.size(),
                    docs.size(), remote, token.name().isEmpty() ? "an unnamed token" : "token [" + token.name() + "]", S2SDecoder.printable(refused));
            }
        }
        return allowed;
    }

    private static LongPredicate room(MemoryGuard.Reservation memory) {
        return memory == null ? bytes -> true : memory::grow;
    }

    static String token(String authorization) {
        return authorization.regionMatches(true, 0, "Splunk ", 0, 7) ? authorization.substring(7).trim() : authorization.trim();
    }

    /**
     * Decode a body and assemble its events, all of them: nothing is held back for a later request, so
     * every event is indexed before the forwarder is answered (it deletes what it was told succeeded).
     * A multi-line event the forwarder split across two requests therefore becomes two events.
     * A body that fails to decode, or holds a record that can't be made into events
     * ({@link EventAssembler#error}), is salvaged: the events before the problem are kept and the body
     * itself becomes an error document, so the forwarder can be answered 200 instead of resending it
     * forever.
     */
    List<EventAssembler.Doc> decode(byte[] body, String remote, String remoteAddress, Map<String, String> headers) {
        return decode(new BytesArray(body), remote, remoteAddress, headers, null);
    }

    /**
     * As above, reading the body in place. With a reservation, its size follows the inflated body
     * ({@link MemoryGuard#PER_INFLATED_BYTE}), while it inflates and after, and grows with every record
     * and event made from it ({@link S2SDecoder#PER_RECORD}, {@link EventAssembler#PER_EVENT}) and with
     * their fields: a body of tiny events takes far more heap than its size. Null means no room for it:
     * answer busy.
     */
    List<EventAssembler.Doc> decode(BytesReference body, String remote, String remoteAddress, Map<String, String> headers, MemoryGuard.Reservation memory) {
        long now = System.currentTimeMillis();
        S2SDecoder.Batch batch;
        String error = null;
        try {
            // the reservation follows the output as it inflates, so a body that turns out too large stops there
            byte[] inflated = S2SDecoder.inflate(body, memory == null ? total -> true
                : total -> memory.atLeast(body.length() + MemoryGuard.PER_INFLATED_BYTE * total));
            if (memory != null && memory.resize(body.length() + (long) MemoryGuard.PER_INFLATED_BYTE * inflated.length) == false) {
                return null;
            }
            batch = S2SDecoder.decodeInflated(inflated, room(memory));
        } catch (S2SDecoder.NoRoom e) {
            return null;
        } catch (S2SDecoder.S2SFormatException e) {
            batch = e.partialBatch();
            error = e.getMessage();
        }
        RequestInfo request = RequestInfo.of(nodeName, remoteAddress, headers, body.length(), batch, now, tokens::nameForHash,
            proxies.contains(remoteAddress));
        EventAssembler assembler = new EventAssembler(CONTINUATION, MAX_EVENT_BYTES, room(memory));
        List<EventAssembler.Doc> docs;
        try {
            docs = new ArrayList<>(assembler.accept(remote, batch.events(), now, request));
            docs.addAll(assembler.flushAll(now));
        } catch (S2SDecoder.NoRoom e) {
            return null;
        }
        if (error == null) {
            error = assembler.error();
        }
        if (error != null) {
            if (undecodableWarning.ready(now)) {
                // every one of them is indexed as an error document: this is only a pointer to those
                logger.warn("splunk_forwarders: undecodable payload from {} ({} bytes, {} events recovered): {}; logged once a minute", remote, body.length(), docs.size(), error);
            }
            String b64 = body.length() <= MAX_ERROR_BODY_BYTES ? Base64.getEncoder().encodeToString(BytesReference.toBytes(body)) : null;
            docs.add(new EventAssembler.Doc(null, null, null, null, null, now, null,
                "splunk_forwarders: undecodable forwarder payload: " + error, Map.of(), remote, null, request, 0, 0, error, b64));
        }
        return docs;
    }
}
