package com.shieldprotect.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionMlModelTest {

    @Test
    fun returnsNullWhenNoPermissionsAreProvided() {
        val model = model()
        assertNull(model.predict(null))
        assertNull(model.predict(emptyList()))
    }

    @Test
    fun recognizesQualifiedAndShortPermissionNamesCaseInsensitively() {
        val prediction = model().predict(listOf("android.permission.READ_SMS", "send_sms"))
        assertEquals(2, prediction?.matchedFeatures)
        assertEquals(95, prediction?.scorePercent)
        assertTrue(prediction?.aboveThreshold == true)
    }

    @Test
    fun duplicatePermissionFormsOnlyContributeOneFeature() {
        val prediction = model().predict(listOf("android.permission.READ_SMS", "READ_SMS"))
        assertEquals(1, prediction?.matchedFeatures)
        assertEquals(73, prediction?.scorePercent)
        assertFalse(prediction?.aboveThreshold == true)
    }

    @Test
    fun clampsExtremeModelScoresToValidPercentRange() {
        val high = model(intercept = 100.0).predict(listOf("READ_SMS"))
        val low = model(intercept = -100.0).predict(listOf("READ_SMS"))
        assertEquals(100, high?.scorePercent)
        assertEquals(0, low?.scorePercent)
    }

    private fun model(intercept: Double = -1.0) = PermissionMlModel(
        featureNames = arrayOf("READ_SMS", "SEND_SMS"),
        coefficients = doubleArrayOf(2.0, 2.0),
        intercept = intercept,
        thresholdPercent = 80,
        trainingSamples = 10,
        validationAccuracyPercent = null,
        validationPrecisionPercent = null,
        validationRecallPercent = null,
        validationF1Percent = null
    )
}
