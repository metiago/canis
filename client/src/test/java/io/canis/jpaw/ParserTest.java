package io.canis.jpaw;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.canis.jpaw.utils.Parser;
import org.junit.jupiter.api.Test;

class ParserTest {

    @Test
    void testStringParsing() {
        var message = "|s>Hello World";
        var result = Parser.parseString(message);
        assertEquals("Hello World", result, "Parsed string does not match expected value");
    }

    @Test
    void testStringParsingOnlyRemovesLeadingPrefix() {
        var message = "|s>Hello |s> World";
        var result = Parser.parseString(message);
        assertEquals("Hello |s> World", result);
    }
}
