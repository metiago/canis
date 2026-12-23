package io.canis.store;

record StoredKey(String name, String publicKey, OffHeapSecret privateKey) {

    Entry metadata() {
        return new Entry(name, publicKey);
    }
}
