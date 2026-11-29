package com.edgetee.supervisor;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Bounded process-memory cache for exact public transfer or import results. */
public final class ExactParcelCache {
    private static final int LIMIT = 2;
    private final Map<String, Entry> entries = new HashMap<>();

    private static final class Entry {
        final byte[] transcript, binding, result;
        Entry(byte[] transcript, byte[] binding, byte[] result) {
            this.transcript = transcript.clone();
            this.binding = binding.clone();
            this.result = result.clone();
        }
    }

    public synchronized byte[] get(byte[] transcript, byte[] binding) throws Exception {
        Entry entry = entries.get(key(transcript));
        if (entry == null) return null;
        if (!Arrays.equals(entry.transcript, transcript)
                || !Arrays.equals(entry.binding, binding))
            throw new SecurityException("cached parcel input differs");
        return entry.result.clone();
    }

    public synchronized void put(byte[] transcript, byte[] binding, byte[] result)
            throws Exception {
        if (binding == null || result == null)
            throw new IllegalArgumentException("complete parcel result required");
        String key = key(transcript);
        Entry current = entries.get(key);
        if (current != null) {
            if (!Arrays.equals(current.transcript, transcript)
                    || !Arrays.equals(current.binding, binding)
                    || !Arrays.equals(current.result, result))
                throw new SecurityException("cached parcel result differs");
            return;
        }
        if (entries.size() >= LIMIT)
            throw new SecurityException("parcel cache capacity reached");
        entries.put(key, new Entry(transcript, binding, result));
    }

    public synchronized void requireCapacity(byte[] transcript) throws Exception {
        if (!entries.containsKey(key(transcript)) && entries.size() >= LIMIT)
            throw new SecurityException("parcel cache capacity reached");
    }

    public synchronized void clear() { entries.clear(); }

    private static String key(byte[] transcript) throws Exception {
        if (transcript == null || transcript.length != 520)
            throw new IllegalArgumentException("canonical transcript required");
        return PixelProtocolV1.toHex(MessageDigest.getInstance("SHA-256")
                .digest(transcript));
    }
}
