package co.elastic.s2shttp;

import org.junit.jupiter.api.Test;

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
}
