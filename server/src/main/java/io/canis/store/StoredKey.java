package io.canis.store;

record StoredKey(String name, String publicKey, String privateKey) {

    Entry metadata() {
        return new Entry(name, publicKey);
    }
}
