package io.canis.store;

import io.canis.crypto.Cryptographer;
import io.canis.protocol.ServiceNameValidator;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class StoreSerializer {

    private static final byte[] STORE_MAGIC = "CANISDB1".getBytes(StandardCharsets.US_ASCII);
    private static final ValueLayout.OfInt BIG_ENDIAN_INT =
            ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
    private static final int MAX_ENTRIES = 100_000;
    private static final int MAX_FIELD_BYTES = 1_000_000;

    private StoreSerializer() {}

    static byte[] serialize(Map<String, StoredKey> map) throws IOException {
        List<byte[][]> encodedEntries = new ArrayList<>(map.size());
        try {
            long totalSize = (long) STORE_MAGIC.length + Integer.BYTES;
            for (Map.Entry<String, StoredKey> mapEntry : map.entrySet()) {
                StoredKey entry = mapEntry.getValue();
                byte[][] fields = new byte[4][];
                encodedEntries.add(fields);
                fields[0] = encodeUtf8(mapEntry.getKey());
                fields[1] = encodeUtf8(entry.name());
                fields[2] = encodeUtf8(entry.publicKey());
                fields[3] = entry.privateKey().encodeBase64Bytes();
                for (byte[] field : fields) {
                    totalSize += Integer.BYTES + (field == null ? 0L : field.length);
                }
            }
            if (totalSize > Integer.MAX_VALUE) {
                throw new IOException("Serialized CANIS store exceeds maximum size");
            }
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment buf = arena.allocate(totalSize);
                try {
                    long offset = 0;
                    MemorySegment.copy(STORE_MAGIC, 0, buf, ValueLayout.JAVA_BYTE, offset, STORE_MAGIC.length);
                    offset += STORE_MAGIC.length;
                    buf.set(BIG_ENDIAN_INT, offset, encodedEntries.size());
                    offset += Integer.BYTES;
                    for (byte[][] fields : encodedEntries) {
                        for (byte[] field : fields) {
                            offset = writeBytes(buf, offset, field);
                        }
                    }
                    return buf.toArray(ValueLayout.JAVA_BYTE);
                } finally {
                    buf.fill((byte) 0);
                }
            }
        } finally {
            for (byte[][] fields : encodedEntries) {
                for (byte[] field : fields) {
                    if (field != null) {
                        Arrays.fill(field, (byte) 0);
                    }
                }
            }
        }
    }

    static Map<String, StoredKey> deserialize(byte[] data) throws IOException {
        Map<String, StoredKey> result = new ConcurrentHashMap<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            byte[] magic = new byte[STORE_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, STORE_MAGIC)) {
                throw new IOException("Invalid CANIS store format.");
            }

            int count = in.readInt();
            if (count < 0 || count > MAX_ENTRIES) {
                throw new IOException("Invalid CANIS store entry count: " + count);
            }

            for (int i = 0; i < count; i++) {
                String key = readString(in);
                String name = readString(in);
                String publicKey = readString(in);
                byte[] privateKeyBase64 = readBytes(in);
                byte[] rawPrivateKey = null;
                OffHeapSecret secret = null;
                boolean stored = false;
                try {
                    if (key == null
                            || name == null
                            || publicKey == null
                            || privateKeyBase64 == null
                            || !key.equals(name)
                            || !ServiceNameValidator.isValid(name)) {
                        throw new IOException("Invalid CANIS store entry.");
                    }
                    try {
                        rawPrivateKey = Base64.getDecoder().decode(privateKeyBase64);
                    } catch (IllegalArgumentException e) {
                        throw new IOException("Invalid CANIS store RSA key pair");
                    }
                    Cryptographer.validateRsaKeyPair(publicKey, rawPrivateKey);
                    secret = new OffHeapSecret(rawPrivateKey);
                    if (result.putIfAbsent(key, new StoredKey(name, publicKey, secret)) != null) {
                        throw new IOException("Duplicate CANIS store entry");
                    }
                    stored = true;
                } finally {
                    if (privateKeyBase64 != null) {
                        Arrays.fill(privateKeyBase64, (byte) 0);
                    }
                    if (rawPrivateKey != null) {
                        Arrays.fill(rawPrivateKey, (byte) 0);
                    }
                    if (secret != null && !stored) {
                        secret.close();
                    }
                }
            }
            if (in.read() != -1) {
                throw new IOException("Trailing CANIS store data");
            }
            return result;
        } catch (Throwable t) {
            for (StoredKey entry : result.values()) {
                entry.privateKey().close();
            }
            result.clear();
            throw t;
        }
    }

    private static byte[] encodeUtf8(String value) {
        return value == null ? null : value.getBytes(StandardCharsets.UTF_8);
    }

    private static long writeBytes(MemorySegment buf, long offset, byte[] bytes) {
        if (bytes == null) {
            buf.set(BIG_ENDIAN_INT, offset, -1);
            return offset + Integer.BYTES;
        }
        buf.set(BIG_ENDIAN_INT, offset, bytes.length);
        offset += Integer.BYTES;
        if (bytes.length > 0) {
            MemorySegment.copy(bytes, 0, buf, ValueLayout.JAVA_BYTE, offset, bytes.length);
        }
        return offset + bytes.length;
    }

    private static String readString(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length < 0 || length > MAX_FIELD_BYTES || length > in.available()) {
            return null;
        }
        byte[] bytes = new byte[length];
        try {
            in.readFully(bytes);
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length == -1) {
            return null;
        }
        if (length < 0 || length > MAX_FIELD_BYTES || length > in.available()) {
            throw new IOException("Invalid CANIS store field length");
        }
        byte[] bytes = new byte[length];
        try {
            in.readFully(bytes);
            return bytes;
        } catch (IOException | RuntimeException e) {
            Arrays.fill(bytes, (byte) 0);
            throw e;
        }
    }
}
