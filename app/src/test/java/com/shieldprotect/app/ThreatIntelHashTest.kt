package com.shieldprotect.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ThreatIntelHashTest {

    @Test
    fun trimsAndLowercasesValidSha256() {
        val expected = "a".repeat(64)
        assertEquals(expected, ThreatIntelHash.normalize("  ${expected.uppercase()}  "))
    }

    @Test
    fun rejectsIncorrectLengthAndNonHexCharacters() {
        assertNull(ThreatIntelHash.normalize("a".repeat(63)))
        assertNull(ThreatIntelHash.normalize("g" + "a".repeat(63)))
    }

    @Test
    fun rejectsEmbeddedWhitespaceAndEmptyValues() {
        assertNull(ThreatIntelHash.normalize("a".repeat(32) + " " + "a".repeat(32)))
        assertNull(ThreatIntelHash.normalize(""))
    }
}
