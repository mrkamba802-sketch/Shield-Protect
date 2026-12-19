package com.shieldprotect.app

import java.util.Locale

internal data class ThreatReasonExplanation(
    val category: String,
    val basis: String,
    val context: String
)

/**
 * Converts technical detection reasons into short explanations without
 * upgrading heuristic or ML signals into confirmed malware verdicts.
 */
internal object ThreatReasonExplainer {

    fun explain(reason: String): ThreatReasonExplanation {
        val normalized = reason.lowercase(Locale.ROOT)
        return when {
            normalized.contains("sha-256 найден") -> ThreatReasonExplanation(
                category = "Совпадение с базой угроз",
                basis = "Сравнение SHA-256",
                context = "Хеш совпал с индикатором локальной базы. Это сильный сигнал для проверки источника и файла; сам образец не запускался."
            )
            normalized.contains("ml-модель") || normalized.contains("модель разрешений") -> ThreatReasonExplanation(
                category = "Сигнал ML-модели",
                basis = "Разрешения из манифеста APK",
                context = "Модель оценивает только набор разрешений. Балл не является вероятностью заражения и не подтверждает вредоносность."
            )
            normalized.contains("accessibility") ||
                normalized.contains("специальных возможностей") ||
                normalized.contains("права администратора") ||
                normalized.contains("доступ к sms") ||
                normalized.contains("overlay") -> ThreatReasonExplanation(
                category = "Сочетание чувствительных доступов",
                basis = "Разрешения и компоненты Android",
                context = "Такие функции бывают нужны легитимным приложениям. Важно проверить, ожидаемы ли эти полномочия для данного приложения и его издателя."
            )
            normalized.contains("экспортируемых компонентов") -> ThreatReasonExplanation(
                category = "Открытые компоненты приложения",
                basis = "Манифест APK",
                context = "Экспортируемые компоненты могут быть нормальной частью приложения. Проверь назначение и необходимость внешнего доступа."
            )
            normalized.contains("отладки") ||
                normalized.contains("debug") ||
                normalized.contains("тестовый") -> ThreatReasonExplanation(
                category = "Признак тестовой сборки",
                basis = "Флаги пакета",
                context = "Отладочные и тестовые сборки часто используются разработчиками. Этот признак сам по себе не говорит о заражении."
            )
            normalized.contains("исполняемый") || normalized.contains("сценарный формат") -> ThreatReasonExplanation(
                category = "Исполняемый формат",
                basis = "Тип файла",
                context = "Исполняемый формат сам по себе не означает угрозу. Не запускай неизвестный файл и проверяй его происхождение."
            )
            else -> ThreatReasonExplanation(
                category = "Дополнительный сигнал",
                basis = "Результат локального анализа",
                context = "Это повод проверить приложение или файл и его источник; отдельный технический признак не является доказательством заражения."
            )
        }
    }

    fun categories(reasons: Iterable<String>): List<String> =
        reasons.asSequence()
            .filter { it.isNotBlank() }
            .map { explain(it).category }
            .distinct()
            .take(MAX_CATEGORIES)
            .toList()

    private const val MAX_CATEGORIES = 6
}
