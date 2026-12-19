package com.shieldprotect.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatReasonExplainerTest {

    @Test
    fun labelsKnownHashMatchAsThreatDatabaseEvidence() {
        val result = ThreatReasonExplainer.explain("SHA-256 найден в локальной базе MalwareBazaar: family")
        assertEquals("Совпадение с базой угроз", result.category)
        assertTrue(result.context.contains("сильный сигнал"))
    }

    @Test
    fun keepsMlScoreAsAnAdvisorySignal() {
        val result = ThreatReasonExplainer.explain("ML-модель разрешений: 91/100")
        assertEquals("Сигнал ML-модели", result.category)
        assertTrue(result.context.contains("не является вероятностью заражения"))
    }

    @Test
    fun explainsSensitivePermissionCombinationsWithoutCallingThemMalware() {
        val result = ThreatReasonExplainer.explain("Accessibility + overlay + возможность установки APK")
        assertEquals("Сочетание чувствительных доступов", result.category)
        assertTrue(result.context.contains("легитимным приложениям"))
    }

    @Test
    fun groupsAndDeduplicatesReasonCategories() {
        val categories = ThreatReasonExplainer.categories(
            listOf(
                "SHA-256 найден в локальной базе MalwareBazaar",
                "SHA-256 найден в локальной базе MalwareBazaar: test",
                "ML-модель разрешений: 80/100",
                ""
            )
        )
        assertEquals(
            listOf("Совпадение с базой угроз", "Сигнал ML-модели"),
            categories
        )
    }

    @Test
    fun providesNeutralFallbackForUnrecognizedReasons() {
        val result = ThreatReasonExplainer.explain("Новый технический сигнал")
        assertEquals("Дополнительный сигнал", result.category)
        assertTrue(result.context.contains("не является доказательством"))
    }
}
