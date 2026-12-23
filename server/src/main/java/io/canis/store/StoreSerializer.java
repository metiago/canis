package io.canis.store;

import io.canis.crypto.Cryptographer;
import io.canis.protocol.ServiceNameValidator;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class StoreSerializer {

    private static final byte[] STORE_MAGIC = "CANISDB1".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_ENTRIES = 100_000;
    private static final int MAX_FIELD_BYTES = 1_000_000;

    private StoreSerializer() {}

    static byte[] serialize(Map<String, StoredKey> map) throws IOException {
        ByteArrayOutputStream byteStream = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(byteStream)) {
            out.write(STORE_MAGIC);
            out.writeInt(map.size());
            for (Map.Entry<String, StoredKey> mapEntry : map.entrySet()) {
                StoredKey entry = mapEntry.getValue();
                writeString(out, mapEntry.getKey());
                writeString(out, entry.name());
                writeString(out, entry.publicKey());
                writeString(out, entry.privateKey());
            }
        }
        return byteStream.toByteArray();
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
                String privateKey = readString(in);
                if (key == null
                        || name == null
                        || publicKey == null
                        || privateKey == null
                        || !key.equals(name)
                        || !ServiceNameValidator.isValid(name)) {
                    throw new IOException("Invalid CANIS store entry.");
                }
                Cryptographer.validateRsaKeyPair(publicKey, privateKey);
                if (result.putIfAbsent(key, new StoredKey(name, publicKey, privateKey)) != null) {
                    throw new IOException("Duplicate CANIS store entry");
                }
            }
            if (in.read() != -1) {
                throw new IOException("Trailing CANIS store data");
            }
        }
        return result;
    }

    private static void writeString(DataOutputStream out, String value) throws IOException {
        if (value == null) {
            out.writeInt(-1);
            return;
        }

        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        try {
            out.writeInt(bytes.length);
            out.write(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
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
}
