package co.elastic.s2shttp;

import org.elasticsearch.common.settings.Settings;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class S2SServiceTests {

    private static S2SService service(String... tokens) {
        List<String> fingerprints = java.util.Arrays.stream(tokens).map(RequestInfo::sha256).toList();
        return new S2SService(Settings.builder().putList("splunk_forwarders.token_sha256", fingerprints).build(), null, null);
    }

    @Test
    void tokenCheck() {
        S2SService svc = service("good");
        assertEquals(S2SService.NO_TOKEN, svc.checkToken(null));
        assertEquals(S2SService.NO_TOKEN, svc.checkToken(" "));
        assertNull(svc.checkToken("Splunk good"));
        assertNull(svc.checkToken("splunk good")); // the scheme is case-insensitive
        assertNull(svc.checkToken("Splunk good "));
        assertEquals(S2SService.BAD_TOKEN, svc.checkToken("Splunk "));
        assertEquals(S2SService.BAD_TOKEN, svc.checkToken("Splunk bad"));
        assertEquals(S2SService.BAD_TOKEN, service().checkToken("Splunk good")); // an empty list rejects everything
    }

    /** The fingerprint stored on documents is the one the token check matched. */
    @Test
    void storedFingerprintIsTheCheckedOne() {
        S2SDecoder.Batch none = new S2SDecoder.Batch(List.of(), 0);
        for (String header : List.of("Splunk good", "splunk good", "Splunk  good ", "good")) {
            RequestInfo r = RequestInfo.of("n", null, java.util.Map.of("Authorization", header), 0, none, 0, sha -> null, false);
            assertEquals(RequestInfo.sha256("good"), r.tokenSha256(), header);
        }
    }

    /** Warnings a sender can cause with every request are logged once a minute, not once a request. */
    @Test
    void warningsASenderCausesAreLoggedOnceAMinute() {
        S2SService.Throttle t = new S2SService.Throttle();
        long now = 1_790_000_000_000L;
        assertEquals(true, t.ready(now));
        assertEquals(false, t.ready(now + 1));
        assertEquals(false, t.ready(now + 60_000));
        assertEquals(true, t.ready(now + 60_001));
        assertEquals(false, t.ready(now + 60_002));
    }

    private static EventAssembler.Doc doc(String index, String message) {
        return new EventAssembler.Doc("h", "/x.log", "st", index, null, 0, null, message, java.util.Map.of(), "", null, null, 0, 1, null, null);
    }

    /**
     * Events outside their token's scope are dropped and the rest indexed: the forwarder is answered for
     * the batch, where a refusal would have it resend the same batch forever.
     */
    @Test
    void eventsOutsideTheTokensScopeAreDropped() {
        S2SIndexer ix = new S2SIndexer(null, null, Settings.builder().put("xpack.security.enabled", false)
            .put("splunk_forwarders.target", "logs-splunk.s2s-{index}").build());
        S2SService svc = new S2SService(Settings.builder().putList("splunk_forwarders.token_sha256",
            "web=" + RequestInfo.sha256("scoped") + ":logs-splunk.s2s-web*|logs-splunk.s2s-db", RequestInfo.sha256("any")).build(), ix, null);
        List<EventAssembler.Doc> docs = List.of(doc("web", "1"), doc("_internal", "2"), doc("Web-Prod", "3"), doc("db", "4"), doc("main", "5"),
            doc(null, "6"), doc("x\n\u0000" + "y".repeat(1_000), "7"));

        S2SService.Access scoped = svc.authorize("Splunk scoped");
        assertNull(scoped.denied());
        assertEquals(List.of("1", "3", "4"), svc.inScope(docs, scoped.token(), "10.0.0.2").stream().map(EventAssembler.Doc::message).toList());
        // again within the minute: the warning is not logged, the events are dropped all the same
        assertEquals(3, svc.inScope(docs, scoped.token(), "10.0.0.2").size());
        assertEquals(List.of(), svc.inScope(List.of(doc("main", "5")), scoped.token(), "10.0.0.2"));
        assertEquals(List.of(), svc.inScope(List.of(), scoped.token(), "10.0.0.2"));

        // a token without a scope sends anywhere, as before
        S2SService.Access any = svc.authorize("Splunk any");
        assertEquals(docs, svc.inScope(docs, any.token(), "10.0.0.2"));

        // with a fixed target a scope is all or nothing
        ix.setTarget("logs-splunk.s2s-default");
        assertEquals(List.of(), svc.inScope(docs, scoped.token(), "10.0.0.2"));
        ix.setTarget("logs-splunk.s2s-web");
        assertEquals(docs, svc.inScope(docs, scoped.token(), "10.0.0.2"));

        assertEquals(S2SService.BAD_TOKEN, svc.authorize("Splunk other").denied());
        assertNull(svc.authorize("Splunk other").token());
        assertEquals(S2SService.NO_TOKEN, svc.authorize(null).denied());
    }

    /** The entry a request was accepted with is the one its events are checked against, whatever the list becomes meanwhile. */
    @Test
    void scopeIsTheOneTheRequestWasAcceptedWith() {
        S2SIndexer ix = new S2SIndexer(null, null, Settings.builder().put("xpack.security.enabled", false).build());
        S2SService svc = new S2SService(Settings.builder().putList("splunk_forwarders.token_sha256",
            RequestInfo.sha256("t") + ":logs-other-*").build(), ix, null);
        S2SService.Access access = svc.authorize("Splunk t");
        svc.tokens.set(List.of(RequestInfo.sha256("t")));
        assertEquals(List.of(), svc.inScope(List.of(doc("main", "1")), access.token(), "10.0.0.2"));
        assertEquals(1, svc.inScope(List.of(doc("main", "1")), svc.authorize("Splunk t").token(), "10.0.0.2").size());
    }
}
