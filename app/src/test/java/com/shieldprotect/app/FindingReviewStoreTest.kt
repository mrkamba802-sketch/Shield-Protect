package com.shieldprotect.app

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FindingReviewStoreTest {
    @Test
    fun persistsReviewAndIgnoreStatusesAndCanRestore() {
        val directory = Files.createTempDirectory("finding-review-status").toFile()
        try {
            val key = FindingReviewStore.keyFor(FindingReviewType.APP, "com.example.app|permissions")
            val store = FindingReviewStore(directory)
            val first = store.register(key, FindingReviewType.APP, 1_800_000_000_000L)
            assertEquals(FindingReviewStatus.NEW, first.status)

            store.setStatus(key, FindingReviewType.APP, FindingReviewStatus.REVIEWED, 1_800_000_000_010L)
            store.setStatus(key, FindingReviewType.APP, FindingReviewStatus.IGNORED, 1_800_000_000_020L)
            store.setStatus(key, FindingReviewType.APP, FindingReviewStatus.NEW, 1_800_000_000_030L)

            val reloaded = FindingReviewStore(directory)
            val state = reloaded.state(key, FindingReviewType.APP)!!
            assertEquals(FindingReviewStatus.NEW, state.status)
            assertEquals(1_800_000_000_000L, state.firstSeenAt)
            assertEquals(3, reloaded.events().size)
            assertEquals(FindingReviewAction.RESTORED, reloaded.events().first().action)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun identifiersAreOneWayAndDoNotPersistOriginalValues() {
        val directory = Files.createTempDirectory("finding-review-private").toFile()
        try {
            val stableIdentifier = "com.example.private.package|sensitive reason"
            val key = FindingReviewStore.keyFor(FindingReviewType.APP, stableIdentifier)
            val store = FindingReviewStore(directory)
            store.register(key, FindingReviewType.APP, 1_800_000_000_000L)
            store.setStatus(key, FindingReviewType.APP, FindingReviewStatus.REVIEWED, 1_800_000_000_001L)

            val raw = File(directory, "finding_review_state.tsv").readText() +
                File(directory, "finding_review_events.tsv").readText()
            assertFalse(raw.contains(stableIdentifier))
            assertFalse(raw.contains("com.example.private.package"))
            assertTrue(raw.contains(key))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun keysAreScopedToTypeAndStableIdentifier() {
        val appKey = FindingReviewStore.keyFor(FindingReviewType.APP, "same-value")
        val fileKey = FindingReviewStore.keyFor(FindingReviewType.FILE, "same-value")
        val otherKey = FindingReviewStore.keyFor(FindingReviewType.APP, "other-value")
        assertNotEquals(appKey, fileKey)
        assertNotEquals(appKey, otherKey)
    }

    @Test
    fun retainsOnlyLatestOneHundredStatusEvents() {
        val directory = Files.createTempDirectory("finding-review-limit").toFile()
        try {
            val key = FindingReviewStore.keyFor(FindingReviewType.FILE, "file-hash")
            val store = FindingReviewStore(directory)
            store.register(key, FindingReviewType.FILE, 1_800_000_000_000L)
            repeat(105) { index ->
                val status = if (index % 2 == 0) FindingReviewStatus.REVIEWED else FindingReviewStatus.IGNORED
                store.setStatus(key, FindingReviewType.FILE, status, 1_800_000_000_001L + index)
            }
            val events = store.events()
            assertEquals(100, events.size)
            assertEquals(1_800_000_000_006L, events.last().timestamp)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test
    fun clearRemovesReviewMetadataOnly() {
        val directory = Files.createTempDirectory("finding-review-clear").toFile()
        try {
            val unrelated = File(directory, "threat_intel_recent.json").apply { writeText("{}") }
            val key = FindingReviewStore.keyFor(FindingReviewType.FILE, "file-hash")
            val store = FindingReviewStore(directory)
            store.register(key, FindingReviewType.FILE, 1_800_000_000_000L)
            store.setStatus(key, FindingReviewType.FILE, FindingReviewStatus.IGNORED, 1_800_000_000_001L)
            store.clear()

            assertTrue(store.events().isEmpty())
            assertEquals(null, store.state(key, FindingReviewType.FILE))
            assertTrue(unrelated.isFile)
        } finally {
            directory.deleteRecursively()
        }
    }
}
