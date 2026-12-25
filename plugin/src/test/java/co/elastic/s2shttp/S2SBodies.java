package co.elastic.s2shttp;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.DeflaterOutputStream;

/** Builds S2S request bodies for tests: one meta record, then event records. */
final class S2SBodies {
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    S2SBodies meta(long headerCount) {
        out.write(0xfe);
        varint(1);
        nstr("source::/var/log/x.log");
        nstr("host::h1");
        nstr("sourcetype::st");
        nstr("ch");
        varint(headerCount);
        return this;
    }

    /** {@code n} event records with this text, each at its own file offset. */
    S2SBodies events(int n, String raw) {
        for (int i = 0; i < n; i++) {
            out.write(0xfc);
            varint(1);
            varint(0x23b);
            varint(7);
            varint(i * 100L);
            varint(i);
            varint(1_790_000_000L);
            varint(0);
            str(raw);
        }
        return this;
    }

    /** Another meta record: {@code headers} empty CSV header names. */
    S2SBodies meta(long id, int headers) {
        out.write(0xfe);
        varint(id);
        varint(0);
        varint(0);
        varint(0);
        varint(0);
        varint(headers);
        out.writeBytes(new byte[headers]);
        return this;
    }

    /** One structured event with a raw of {@code rawLen} bytes and {@code refs} fields that each point at its first {@code refLen}. */
    S2SBodies refEvent(int rawLen, int refs, int refLen) {
        eventStart(0x4a, refs);
        for (int i = 0; i < refs; i++) {
            out.write(0x0f); // named field, a slice of raw
            str("k");
            varint(0);
            varint(refLen);
        }
        str("x".repeat(rawLen));
        return this;
    }

    /** One structured event with {@code parts} date parts and nothing else. */
    S2SBodies datePartEvent(int parts) {
        eventStart(0x4a, parts);
        for (int i = 0; i < parts; i++) {
            out.write(0x40);
            varint(1);
            varint(1);
        }
        str("x");
        return this;
    }

    /** One unstructured record of this text carrying one indexed field (as inputs.conf _meta adds). */
    S2SBodies fieldEvent(String key, String value, String raw) {
        eventStart(0x23b, 1);
        out.write(0x07); // named field, a string
        str(key);
        str(value);
        str(raw);
        return this;
    }

    /** One metric event whose only measurement points past its (empty) values. */
    S2SBodies metricEvent(String name) {
        eventStart(0x1004a, 1);
        out.write(0x13); // named field, a metric measurement
        str(name);
        varint(100);
        str("");
        str("x");
        return this;
    }

    private void eventStart(long flags, int fields) {
        out.write(0xfc);
        varint(1);
        varint(flags);
        varint(7);
        varint(0);
        varint(0);
        varint(1_790_000_000L);
        varint(fields);
    }

    byte[] inflated() {
        return out.toByteArray();
    }

    /** As the forwarder sends it: 0xf9 and zlib. */
    byte[] body() {
        ByteArrayOutputStream z = new ByteArrayOutputStream();
        z.write(0xf9);
        try (DeflaterOutputStream d = new DeflaterOutputStream(z)) {
            d.write(out.toByteArray());
        } catch (java.io.IOException e) {
            throw new AssertionError(e);
        }
        return z.toByteArray();
    }

    private void varint(long v) {
        while ((v & ~0x7fL) != 0) {
            out.write((int) ((v & 0x7f) | 0x80));
            v >>>= 7;
        }
        out.write((int) v);
    }

    private void str(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        varint(b.length);
        out.writeBytes(b);
    }

    private void nstr(String s) {
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        varint(b.length + 1);
        out.writeBytes(b);
    }
}
