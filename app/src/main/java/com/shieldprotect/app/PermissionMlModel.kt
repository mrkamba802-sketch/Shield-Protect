package com.shieldprotect.app

import android.content.Context
import org.json.JSONObject
import java.util.Locale
import kotlin.math.exp
import kotlin.math.roundToInt

data class PermissionMlPrediction(
    val scorePercent: Int,
    val thresholdPercent: Int,
    val matchedFeatures: Int,
    val featureCount: Int
) {
    val aboveThreshold: Boolean
        get() = scorePercent >= thresholdPercent
}

/**
 * Offline logistic-regression classifier trained on TUANDROMD permission features.
 *
 * The model only consumes requested permission names available from an APK
 * manifest. It does not inspect DEX/API calls or runtime behaviour. Its output
 * is a model score, not a calibrated real-world malware probability.
 */
class PermissionMlModel internal constructor(
    private val featureNames: Array<String>,
    private val coefficients: DoubleArray,
    private val intercept: Double,
    val thresholdPercent: Int,
    val trainingSamples: Int,
    val validationAccuracyPercent: Int?,
    val validationPrecisionPercent: Int?,
    val validationRecallPercent: Int?,
    val validationF1Percent: Int?
) {

    val featureCount: Int
        get() = featureNames.size

    fun predict(requestedPermissions: Collection<String>?): PermissionMlPrediction? {
        if (requestedPermissions.isNullOrEmpty()) return null

        val tokens = HashSet<String>(requestedPermissions.size * 3)
        requestedPermissions.forEach { rawPermission ->
            val normalized = rawPermission.uppercase(Locale.ROOT)
            tokens.add(normalized)

            val marker = ".PERMISSION."
            val markerIndex = normalized.indexOf(marker)
            if (markerIndex >= 0) {
                tokens.add(normalized.substring(markerIndex + marker.length))
            }

            val suffix = normalized.substringAfterLast('.', normalized)
            if (suffix.isNotBlank()) tokens.add(suffix)
        }

        var logit = intercept
        var matched = 0
        for (index in featureNames.indices) {
            if (tokens.contains(featureNames[index])) {
                logit += coefficients[index]
                matched++
            }
        }

        val probability = when {
            logit >= 30.0 -> 1.0
            logit <= -30.0 -> 0.0
            else -> 1.0 / (1.0 + exp(-logit))
        }
        val score = (probability * 100.0).roundToInt().coerceIn(0, 100)

        return PermissionMlPrediction(
            scorePercent = score,
            thresholdPercent = thresholdPercent,
            matchedFeatures = matched,
            featureCount = featureNames.size
        )
    }

    companion object {
        private const val ASSET_NAME = "permission_ml_model.json"
        private val LOAD_LOCK = Any()

        @Volatile
        private var cached: PermissionMlModel? = null

        @Volatile
        private var loadAttempted = false

        fun get(context: Context): PermissionMlModel? {
            cached?.let { return it }
            if (loadAttempted) return null

            synchronized(LOAD_LOCK) {
                cached?.let { return it }
                if (loadAttempted) return null

                loadAttempted = true
                return try {
                    context.applicationContext.assets.open(ASSET_NAME).bufferedReader().use { reader ->
                        fromJson(JSONObject(reader.readText())).also { cached = it }
                    }
                } catch (_: Exception) {
                    null
                }
            }
        }

        private fun fromJson(json: JSONObject): PermissionMlModel {
            val namesJson = json.getJSONArray("featureNames")
            val weightsJson = json.getJSONArray("coefficients")
            require(namesJson.length() > 0) { "ML feature schema is empty" }
            require(namesJson.length() == weightsJson.length()) {
                "ML feature and coefficient sizes do not match"
            }

            val names = Array(namesJson.length()) { index ->
                namesJson.getString(index).uppercase(Locale.ROOT)
            }
            val weights = DoubleArray(weightsJson.length()) { index ->
                weightsJson.getDouble(index)
            }
            val training = json.optJSONObject("training") ?: JSONObject()
            val validationItems = training.optJSONArray("validation")
            val threshold = json.optDouble("threshold", 0.8)
            val chosenValidation = validationItems?.let { items ->
                (0 until items.length())
                    .mapNotNull { items.optJSONObject(it) }
                    .firstOrNull {
                        kotlin.math.abs(it.optDouble("threshold", -1.0) - threshold) < 0.0001
                    }
            }

            fun percent(key: String): Int? =
                if (chosenValidation?.has(key) == true) {
                    (chosenValidation.optDouble(key) * 100.0).roundToInt()
                } else null

            return PermissionMlModel(
                featureNames = names,
                coefficients = weights,
                intercept = json.getDouble("intercept"),
                thresholdPercent = (threshold * 100.0).roundToInt().coerceIn(1, 99),
                trainingSamples = training.optInt("samples", 0),
                validationAccuracyPercent = percent("accuracy"),
                validationPrecisionPercent = percent("precision"),
                validationRecallPercent = percent("recall"),
                validationF1Percent = percent("f1")
            )
        }
    }
}
