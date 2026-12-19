package com.shieldprotect.app

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatTrendStoreTest {
    @Test
    fun firstSnapshotIsBaselineNotNewFindings() {
        val directory = Files.createTempDirectory("trend-baseline").toFile()
        try {
            val firstId = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, "private.package|category")
            val snapshot = ThreatTrendStore(directory).record(
                ThreatTrendSource.INSTALLED_APPS,
                1_800_000_000_000L,
                listOf(ThreatTrendFinding(firstId, ThreatTrendSeverity.HIGH))
            )

            assertFalse(snapshot.hasPrevious)
            assertEquals(0, snapshot.newCount)
            assertEquals(0, snapshot.resolvedCount)
            assertEquals(0, snapshot.unchangedCount)
            assertEquals(1, snapshot.highCount)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun comparesNewResolvedAndUnchangedFindingsAgainstPreviousSameSource() {
        val directory = Files.createTempDirectory("trend-comparison").toFile()
        try {
            val store = ThreatTrendStore(directory)
            val a = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, "app-a")
            val b = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, "app-b")
            val c = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, "app-c")
            store.record(
                ThreatTrendSource.INSTALLED_APPS,
                1_800_000_000_000L,
                listOf(
                    ThreatTrendFinding(a, ThreatTrendSeverity.HIGH),
                    ThreatTrendFinding(b, ThreatTrendSeverity.LOW)
                )
            )

            val next = store.record(
                ThreatTrendSource.INSTALLED_APPS,
                1_800_000_000_100L,
                listOf(
                    ThreatTrendFinding(a, ThreatTrendSeverity.MEDIUM),
                    ThreatTrendFinding(c, ThreatTrendSeverity.HIGH)
                )
            )

            assertTrue(next.hasPrevious)
            assertEquals(1, next.newCount)
            assertEquals(1, next.resolvedCount)
            assertEquals(1, next.unchangedCount)
            assertEquals(1, next.highCount)
            assertEquals(1, next.mediumCount)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun emptySnapshotMarksPreviousFindingsAsResolved() {
        val directory = Files.createTempDirectory("trend-empty").toFile()
        try {
            val store = ThreatTrendStore(directory)
            val id = ThreatTrendStore.fingerprint(ThreatTrendSource.SELECTED_FILE, "file-hash")
            store.record(
                ThreatTrendSource.SELECTED_FILE,
                1_800_000_000_000L,
                listOf(ThreatTrendFinding(id, ThreatTrendSeverity.HIGH))
            )
            val empty = store.record(ThreatTrendSource.SELECTED_FILE, 1_800_000_000_001L, emptyList())

            assertEquals(0, empty.totalCount)
            assertEquals(1, empty.resolvedCount)
            assertEquals(0, empty.newCount)
            assertEquals(0, empty.unchangedCount)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun historiesForDifferentScanTypesDoNotMix() {
        val directory = Files.createTempDirectory("trend-types").toFile()
        try {
            val store = ThreatTrendStore(directory)
            val appId = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, "same-stable-id")
            val fileId = ThreatTrendStore.fingerprint(ThreatTrendSource.SELECTED_FILE, "same-stable-id")
            store.record(
                ThreatTrendSource.INSTALLED_APPS,
                1_800_000_000_000L,
                listOf(ThreatTrendFinding(appId, ThreatTrendSeverity.LOW))
            )
            val file = store.record(
                ThreatTrendSource.SELECTED_FILE,
                1_800_000_000_001L,
                listOf(ThreatTrendFinding(fileId, ThreatTrendSeverity.LOW))
            )

            assertFalse(file.hasPrevious)
            assertEquals(1, store.history(ThreatTrendSource.INSTALLED_APPS).size)
            assertEquals(1, store.history(ThreatTrendSource.SELECTED_FILE).size)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun retainsOnlyThirtySnapshotsPerSourceAndReloadsThem() {
        val directory = Files.createTempDirectory("trend-limit").toFile()
        try {
            val store = ThreatTrendStore(directory)
            repeat(33) { index ->
                store.record(
                    ThreatTrendSource.SHARED_STORAGE,
                    1_800_000_000_000L + index,
                    emptyList()
                )
            }
            val history = ThreatTrendStore(directory).history(ThreatTrendSource.SHARED_STORAGE)
            assertEquals(30, history.size)
            assertEquals(1_800_000_000_003L, history.last().timestamp)
            assertEquals(1_800_000_000_032L, history.first().timestamp)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun persistedHistoryContainsOnlyFingerprintsAndFixedMetadata() {
        val directory = Files.createTempDirectory("trend-privacy").toFile()
        try {
            val original = "com.example.private.app|sensitive-reason"
            val id = ThreatTrendStore.fingerprint(ThreatTrendSource.INSTALLED_APPS, original)
            val store = ThreatTrendStore(directory)
            store.record(
                ThreatTrendSource.INSTALLED_APPS,
                1_800_000_000_000L,
                listOf(ThreatTrendFinding(id, ThreatTrendSeverity.MEDIUM))
            )

            val raw = File(directory, "threat_trend_history.tsv").readText()
            assertFalse(raw.contains(original))
            assertFalse(raw.contains("com.example.private.app"))
            assertTrue(raw.contains(id))
            assertTrue(raw.contains("INSTALLED_APPS"))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun clearRemovesOnlyTrendHistory() {
        val directory = Files.createTempDirectory("trend-clear").toFile()
        try {
            val unrelated = File(directory, "threat_intel_recent.json").apply { writeText("{}") }
            val store = ThreatTrendStore(directory)
            store.record(ThreatTrendSource.SELECTED_FILE, 1_800_000_000_000L, emptyList())
            store.clear()

            assertTrue(store.snapshots().isEmpty())
            assertTrue(unrelated.isFile)
        } finally {
            directory.deleteRecursively()
        }
    }
}
