package com.shieldprotect.app

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatIntelSyncHistoryStoreTest {

    @Test
    fun recordsAndReloadsOnlyFixedFields() {
        val directory = Files.createTempDirectory("threat-history-test").toFile()
        try {
            val store = ThreatIntelSyncHistoryStore(directory)
            store.record(
                ThreatIntelSyncHistoryEntry(
                    timestamp = 1_800_000_000_000L,
                    status = ThreatIntelSyncStatus.SUCCESS,
                    received = 12,
                    added = 4,
                    totalStored = 40
                )
            )

            val entry = ThreatIntelSyncHistoryStore(directory).entries().single()
            assertEquals(ThreatIntelSyncStatus.SUCCESS, entry.status)
            assertEquals(12, entry.received)
            assertEquals(4, entry.added)
            assertEquals(40, entry.totalStored)

            val raw = File(directory, "threat_intel_sync_history.tsv").readText()
            assertFalse(raw.contains("Auth-Key"))
            assertFalse(raw.contains("sha256"))
            assertFalse(raw.contains("malwarebazaar"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun retainsOnlyThirtyNewestEntries() {
        val directory = Files.createTempDirectory("threat-history-limit").toFile()
        try {
            val store = ThreatIntelSyncHistoryStore(directory)
            repeat(35) { index ->
                store.record(
                    ThreatIntelSyncHistoryEntry(
                        timestamp = 1_800_000_000_000L + index,
                        status = ThreatIntelSyncStatus.FAILED
                    )
                )
            }

            val entries = store.entries()
            assertEquals(30, entries.size)
            assertEquals(1_800_000_000_034L, entries.first().timestamp)
            assertEquals(1_800_000_000_005L, entries.last().timestamp)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun clearRemovesOnlyTheHistoryFile() {
        val directory = Files.createTempDirectory("threat-history-clear").toFile()
        try {
            val keep = File(directory, "threat_intel_recent.json").apply { writeText("{}") }
            val store = ThreatIntelSyncHistoryStore(directory)
            store.record(ThreatIntelSyncHistoryEntry(1_800_000_000_000L, ThreatIntelSyncStatus.CANCELLED))
            store.clear()

            assertTrue(store.entries().isEmpty())
            assertTrue(keep.isFile)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun ignoresMalformedRowsWithoutPersistingArbitraryText() {
        val directory = Files.createTempDirectory("threat-history-invalid").toFile()
        try {
            File(directory, "threat_intel_sync_history.tsv").writeText(
                "1800000000000\tSUCCESS\t2\t1\t3\n" +
                    "not-a-time\tFAILED\t0\t0\t0\n" +
                    "1800000000001\tRAW_ERROR_TEXT\t0\t0\t0\n"
            )

            val entries = ThreatIntelSyncHistoryStore(directory).entries()
            assertEquals(1, entries.size)
            assertEquals(ThreatIntelSyncStatus.SUCCESS, entries.single().status)
        } finally {
            directory.deleteRecursively()
        }
    }
}
