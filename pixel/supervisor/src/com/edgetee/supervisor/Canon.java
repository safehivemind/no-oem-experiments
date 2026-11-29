package com.edgetee.supervisor;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Length-prefixed field encoding. Every signed message is built from these, so no
 * two distinct field tuples can produce the same bytes.
 *
 * Without this, concatenating a decimal epoch and a free-form payload is ambiguous:
 * (epoch=1, payload="2abc") and (epoch=12, payload="abc") encode identically, which
 * would let a signature obtained at one epoch be replayed as another — and epoch is
 * exactly the field carrying revocation freshness.
 */
public final class Canon {

    private final ByteArrayOutputStream buf = new ByteArrayOutputStream();

    public Canon field(byte[] b) {
        buf.write(b.length >>> 24); buf.write(b.length >>> 16);
        buf.write(b.length >>> 8);  buf.write(b.length);
        buf.write(b, 0, b.length);
        return this;
    }

    public Canon field(String s) { return field(s.getBytes(StandardCharsets.UTF_8)); }

    public Canon field(long v) { return field(Long.toString(v)); }

    public byte[] bytes() { return buf.toByteArray(); }
}
