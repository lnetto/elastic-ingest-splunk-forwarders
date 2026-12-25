package co.elastic.s2shttp;

import org.junit.jupiter.api.Test;

import org.elasticsearch.common.bytes.BytesArray;
import org.elasticsearch.common.settings.Settings;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Bodies made to cost far more than their size: each must be refused, or charged to the request's reservation, before the memory is taken. */
class HostileBodyTests {

    /** Field references may overlap, so their text is not bounded by the raw they point into: 1,000 x 1,000 bytes from a 1,000-byte event. */
    @Test
    void fieldReferencesFarLargerThanTheirEventAreABadBody() {
        byte[] inflated = new S2SBodies().meta(0).events(1, "kept").refEvent(1_000, 1_000, 1_000).inflated();
        S2SDecoder.S2SFormatException e = assertThrows(S2SDecoder.S2SFormatException.class,
            () -> S2SDecoder.decodeInflated(inflated, bytes -> true));
        assertTrue(e.getMessage().contains("field references"), e.getMessage());
        assertEquals(1, e.partialBatch().events().size(), "the events before it are kept");
    }

    /** What the references resolve to is reserved before it is made, not once per 256 events. */
    @Test
    void resolvedFieldsAreReserved() throws Exception {
        byte[] inflated = new S2SBodies().meta(0).refEvent(100_000, 4, 100_000).inflated();
        AtomicLong asked = new AtomicLong();
        assertEquals(1, S2SDecoder.decodeInflated(inflated, bytes -> asked.addAndGet(bytes) > 0).events().size());
        assertTrue(asked.get() >= 400_000, "asked for " + asked.get());
        assertThrows(S2SDecoder.NoRoom.class, () -> S2SDecoder.decodeInflated(inflated, bytes -> false));
    }

    /** A field takes far more heap than its bytes on the wire (a date part: 3 bytes). */
    @Test
    void tooManyFieldsInOneEventAreABadBody() throws Exception {
        byte[] inflated = new S2SBodies().meta(0).datePartEvent(S2SDecoder.MAX_FIELDS + 1).inflated();
        S2SDecoder.S2SFormatException e = assertThrows(S2SDecoder.S2SFormatException.class,
            () -> S2SDecoder.decodeInflated(inflated, bytes -> true));
        assertTrue(e.getMessage().contains("fields"), e.getMessage());
        // as many as allowed decode, and are reserved
        byte[] most = new S2SBodies().meta(0).datePartEvent(S2SDecoder.MAX_FIELDS).inflated();
        AtomicLong asked = new AtomicLong();
        assertEquals(S2SDecoder.MAX_FIELDS, S2SDecoder.decodeInflated(most, bytes -> asked.addAndGet(bytes) > 0).events().get(0).dateParts().size());
        assertTrue(asked.get() >= (long) S2SDecoder.MAX_FIELDS * S2SDecoder.PER_FIELD, "asked for " + asked.get());
    }

    /** Meta records and their header names are objects too: 7 bytes of body each, or 1. */
    @Test
    void metaRecordsAreReserved() throws Exception {
        S2SBodies metas = new S2SBodies();
        for (int id = 1; id <= 2_000; id++) {
            metas.meta(id, 0);
        }
        AtomicLong asked = new AtomicLong();
        S2SDecoder.decodeInflated(metas.inflated(), bytes -> asked.addAndGet(bytes) > 0);
        assertTrue(asked.get() >= 2_000L * S2SDecoder.PER_META, "asked for " + asked.get());
        assertThrows(S2SDecoder.NoRoom.class, () -> S2SDecoder.decodeInflated(metas.inflated(), bytes -> false));

        byte[] headers = new S2SBodies().meta(1, 50_000).inflated();
        asked.set(0);
        S2SDecoder.decodeInflated(headers, bytes -> asked.addAndGet(bytes) > 0);
        assertTrue(asked.get() >= 50_000L * S2SDecoder.PER_HEADER, "asked for " + asked.get());
        assertThrows(S2SDecoder.NoRoom.class, () -> S2SDecoder.decodeInflated(headers, bytes -> false));
    }

    private static EventAssembler.Doc doc(Map<String, Object> fields, S2SDecoder.Event rec) {
        return new EventAssembler.Doc("h", "s", "st", "main", null, 0L, null, "x", fields, "r", rec, null, 0, 1, null, null);
    }

    /** A slice is measured by what its documents hold, not only their text: every line of a record carries the record's fields. */
    @Test
    void slicesCountFieldsNotOnlyText() {
        Map<String, Object> fields = Map.of("k", "v".repeat(1024 * 1024));
        List<EventAssembler.Doc> docs = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            docs.add(doc(fields, null));
        }
        assertEquals(8, S2SIndexer.sliceEnd(docs, 0), "8 MB of fields");
        assertEquals(100, S2SIndexer.sliceEnd(docs, 99), "at least one doc");
        // the record's metadata is only in the document with splunk_forwarders.metadata: full
        S2SDecoder.Event rec = new S2SDecoder.Event("h", "s", "st", null, "main", 0x23b, 7, 0, 0, 0, Map.of(),
            Map.of("_big", "v".repeat(1024 * 1024)), new byte[0], -1, List.of(), null, List.of());
        docs.clear();
        for (int i = 0; i < 100; i++) {
            docs.add(doc(Map.of(), rec));
        }
        assertEquals(8, S2SIndexer.sliceEnd(docs, 0, true));
        assertEquals(100, S2SIndexer.sliceEnd(docs, 0, false));
    }

    /** One record with a 100 KB field and 200 short lines is 20 MB of documents: no bulk request holds them all. */
    @Test
    void aBulkRequestStaysAboutSliceBytesWhateverTheFields() {
        byte[] body = new S2SBodies().meta(0).fieldEvent("k", "v".repeat(100_000), "a\n".repeat(200)).body();
        S2SService svc = new S2SService(Settings.EMPTY, null, null);
        List<EventAssembler.Doc> docs = svc.decode(body, "r", null, Map.of());
        assertEquals(200, docs.size());
        S2SIndexer ix = new S2SIndexer(null, null, Settings.builder().put("xpack.security.enabled", false).build());
        int to = S2SIndexer.sliceEnd(docs, 0, false);
        long bytes = ix.toBulk(docs.subList(0, to), S2SIndexer.docIds(docs).subList(0, to), 0).estimatedSizeInBytes();
        assertTrue(bytes <= S2SIndexer.SLICE_BYTES + 1024 * 1024, to + " documents, " + bytes + " bytes");
    }

    /** What every line repeats is reserved as the events are made, and a request it can't cover is answered busy. */
    @Test
    void repeatedFieldsAreReserved() throws Exception {
        byte[] inflated = new S2SBodies().meta(0).fieldEvent("k", "v".repeat(100_000), "a\n".repeat(200)).inflated();
        List<S2SDecoder.Event> records = S2SDecoder.decodeInflated(inflated, bytes -> true).events();
        AtomicLong asked = new AtomicLong();
        EventAssembler asm = new EventAssembler(S2SService.CONTINUATION, S2SService.MAX_EVENT_BYTES, bytes -> asked.addAndGet(bytes) > 0);
        List<EventAssembler.Doc> docs = new ArrayList<>(asm.accept("r", records, 0));
        docs.addAll(asm.flushAll(0));
        assertEquals(200, docs.size());
        assertTrue(asked.get() >= 200 * 100_000L, "asked for " + asked.get());

        MemoryGuard g = new MemoryGuard(null, 4L * 1024 * 1024);
        byte[] body = new S2SBodies().meta(0).fieldEvent("k", "v".repeat(100_000), "a\n".repeat(200)).body();
        try (MemoryGuard.Reservation other = g.reserve(); MemoryGuard.Reservation r = g.reserve()) {
            assertTrue(other.resize(1)); // another request in flight: the budget applies
            assertEquals(null, new S2SService(Settings.EMPTY, null, null).decode(new BytesArray(body), "r", null, Map.of(), r), "busy");
        }
    }

    /** A record whose fields times its lines come to more than a whole body may inflate to is an undecodable body, not 100 MB of documents. */
    @Test
    void fieldsRepeatedBeyondTheCapAreABadBody() {
        S2SService svc = new S2SService(Settings.EMPTY, null, null);
        byte[] body = new S2SBodies().meta(0).events(1, "kept").fieldEvent("k", "v".repeat(1024 * 1024), "a\n".repeat(100)).events(1, "after").body();
        List<EventAssembler.Doc> docs = svc.decode(body, "r", null, Map.of());
        assertEquals(2, docs.size(), "the event before it, and the error document");
        assertEquals("kept", docs.get(0).message());
        assertTrue(docs.get(1).error() != null && docs.get(1).error().contains("fields"), String.valueOf(docs.get(1).error()));
        assertTrue(docs.get(1).bodyBase64() != null, "the body is kept");
        // what a forwarder sends: a few indexed fields on every line of a record
        byte[] real = new S2SBodies().meta(0).fieldEvent("env", "v".repeat(1_000), "a\n".repeat(5_000)).body();
        List<EventAssembler.Doc> ok = svc.decode(real, "r", null, Map.of());
        assertEquals(5_000, ok.size());
        assertTrue(ok.stream().allMatch(d -> d.error() == null));
    }

    /** The reservation follows the output while a body inflates: one it can't cover stops there, not once it is all in memory. */
    @Test
    void inflatedBytesAreReservedAsTheyGrow() throws Exception {
        byte[] body = new S2SBodies().meta(0).events(1, "x".repeat(4 * 1024 * 1024)).body(); // 4 MB from 4 KB
        assertTrue(body.length < 16 * 1024, body.length + " bytes");
        AtomicLong most = new AtomicLong();
        assertThrows(S2SDecoder.NoRoom.class, () -> S2SDecoder.inflate(new BytesArray(body), total -> {
            most.set(total);
            return total <= 256 * 1024;
        }));
        assertTrue(most.get() > 256 * 1024 && most.get() <= 1024 * 1024, "stopped when asking for " + most.get());
        byte[] inflated = S2SDecoder.inflate(new BytesArray(body), total -> {
            most.set(total);
            return true;
        });
        assertTrue(inflated.length > 4 * 1024 * 1024 && most.get() >= inflated.length, inflated.length + " inflated, asked for " + most.get());

        MemoryGuard g = new MemoryGuard(null, 1024 * 1024);
        try (MemoryGuard.Reservation other = g.reserve(); MemoryGuard.Reservation r = g.reserve()) {
            assertTrue(other.resize(1)); // another request in flight: the budget applies
            assertTrue(r.resize(body.length * 7L), "what the handler reserves before inflating");
            assertEquals(null, new S2SService(Settings.EMPTY, null, null).decode(new BytesArray(body), "r", null, Map.of(), r), "busy");
        }
        assertEquals(0, g.reserved());
    }

    /** Sender text in an error message (logged, and indexed) is cut short and can't start a line of its own in the log. */
    @Test
    void senderTextInErrorsIsShortAndOnOneLine() {
        byte[] inflated = new S2SBodies().meta(0).metricEvent("cpu\r\n[2026-01-01T00:00:00,000][INFO ] forged\u2028" + "x".repeat(10_000)).inflated();
        S2SDecoder.S2SFormatException e = assertThrows(S2SDecoder.S2SFormatException.class,
            () -> S2SDecoder.decodeInflated(inflated, bytes -> true));
        assertTrue(e.getMessage().startsWith("metric cpu??[2026-01-01T00:00:00,000][INFO ] forged?xxx"), e.getMessage());
        assertTrue(e.getMessage().length() <= S2SDecoder.MAX_MESSAGE + 3, e.getMessage().length() + " characters");
        assertTrue(e.getMessage().chars().noneMatch(Character::isISOControl));
        // a cut never leaves half a character behind: it would fail the error document
        String cut = S2SDecoder.printable("y".repeat(S2SDecoder.MAX_MESSAGE - 1) + "\uD83D\uDE80");
        assertEquals("y".repeat(S2SDecoder.MAX_MESSAGE - 1) + "...", cut);
        assertEquals("unknown opcode 0x99 at 12", S2SDecoder.printable("unknown opcode 0x99 at 12"));
    }
}
