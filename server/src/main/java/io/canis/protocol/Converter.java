package io.canis.protocol;

import io.canis.store.Entry;

/** Converter utility to convert internal objects to string - canis protocol */
public class Converter {

    public static String toMap(Entry entry) {
        return "|ms>name:" + entry.name() + "|ms>publicKey:" + entry.publicKey();
    }
}
