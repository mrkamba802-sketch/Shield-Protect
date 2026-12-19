package com.shieldprotect.app

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

internal data class ScanHistoryEntry(
    val time: Long,
    val source: String,
    val status: String,
    val checkedCount: Int,
    val findingCount: Int,
    val categories: List<String>
)

/**
 * Private, local-only history of scan summaries.
 *
 * File names, package names, hashes, file contents, and personal profile data
 * are deliberately excluded. Only scan type, time, counts, and reason categories
 * are persisted.
 */
internal class ScanHistoryStore(context: Context) {
    private val preferences: SharedPreferences = context.applicationContext.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE
    )

    @Synchronized
    fun record(
        source: String,
        status: String,
        checkedCount: Int,
        findingCount: Int,
        reasons: Iterable<String>
    ) {
        val entry = ScanHistoryEntry(
            time = System.currentTimeMillis(),
            source = source.take(MAX_FIELD_CHARS),
            status = status.take(MAX_FIELD_CHARS),
            checkedCount = checkedCount.coerceAtLeast(0),
            findingCount = findingCount.coerceAtLeast(0),
            categories = ThreatReasonExplainer.categories(reasons)
        )
        val updated = (listOf(entry) + readEntries()).take(MAX_ENTRIES)
        val array = JSONArray()
        updated.forEach { item ->
            array.put(JSONObject().apply {
                put("time", item.time)
                put("source", item.source)
                put("status", item.status)
                put("checked", item.checkedCount)
                put("findings", item.findingCount)
                put("categories", JSONArray(item.categories))
            })
        }
        preferences.edit().putString(KEY_ENTRIES, array.toString()).apply()
    }

    @Synchronized
    fun entries(): List<ScanHistoryEntry> = readEntries()

    @Synchronized
    fun clear() {
        preferences.edit().remove(KEY_ENTRIES).apply()
    }

    private fun readEntries(): List<ScanHistoryEntry> {
        val array = try {
            JSONArray(preferences.getString(KEY_ENTRIES, "[]"))
        } catch (_: Exception) {
            JSONArray()
        }
        val entries = mutableListOf<ScanHistoryEntry>()
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index) ?: continue
            val categoryArray = item.optJSONArray("categories")
            val categories = if (categoryArray == null) emptyList() else buildList {
                for (categoryIndex in 0 until categoryArray.length()) {
                    categoryArray.optString(categoryIndex)
                        .takeIf { it.isNotBlank() }
                        ?.let { add(it.take(MAX_FIELD_CHARS)) }
                }
            }.distinct().take(MAX_CATEGORIES)
            entries.add(
                ScanHistoryEntry(
                    time = item.optLong("time", 0L).coerceAtLeast(0L),
                    source = item.optString("source", "Проверка").take(MAX_FIELD_CHARS),
                    status = item.optString("status", "Неизвестно").take(MAX_FIELD_CHARS),
                    checkedCount = item.optInt("checked", 0).coerceAtLeast(0),
                    findingCount = item.optInt("findings", 0).coerceAtLeast(0),
                    categories = categories
                )
            )
        }
        return entries.take(MAX_ENTRIES)
    }

    companion object {
        private const val PREFS_NAME = "shield_scan_history"
        private const val KEY_ENTRIES = "scan_entries_json"
        private const val MAX_ENTRIES = 100
        private const val MAX_CATEGORIES = 6
        private const val MAX_FIELD_CHARS = 80
    }
}
