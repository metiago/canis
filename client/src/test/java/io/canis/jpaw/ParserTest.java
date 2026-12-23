package io.canis.jpaw;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.canis.jpaw.utils.Parser;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ParserTest {

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({"'|s>Hello World', 'Hello World'", "'|s>Hello |s> World', 'Hello |s> World'"})
    void testStringParsingRemovesOnlyLeadingPrefix(String message, String expected) {
        assertEquals(expected, Parser.parseString(message));
    }
}
