package io.canis.jpaw.utils;

public class Parser {

    public static String parseString(String s) {
        if (s == null) {
            return "";
        }
        if (s.startsWith("|s>")) {
            return s.substring(3);
        }
        return s;
    }
}
