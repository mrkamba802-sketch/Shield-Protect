package com.shieldprotect.app

import java.util.Locale

/**
 * Canonicalizes an externally supplied SHA-256 value and rejects malformed input.
 * Hashes are always represented as 64 lowercase hexadecimal characters.
 */
internal object ThreatIntelHash {
    private val sha256Pattern = Regex("^[0-9a-f]{64}$")

    fun normalize(value: String): String? {
        val normalized = value.trim().lowercase(Locale.ROOT)
        return normalized.takeIf(sha256Pattern::matches)
    }
}
