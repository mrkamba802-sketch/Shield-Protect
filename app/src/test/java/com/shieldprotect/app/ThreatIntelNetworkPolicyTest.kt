package com.shieldprotect.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatIntelNetworkPolicyTest {

    @Test
    fun enabledPreferenceAllowsManualRefresh() {
        assertTrue(ThreatIntelNetworkPolicy.canStartManualSync(true))
    }

    @Test
    fun disabledPreferenceBlocksManualRefresh() {
        assertFalse(ThreatIntelNetworkPolicy.canStartManualSync(false))
    }

    @Test
    fun networkAccessRemainsAnExplicitSettingWithCompatibilityDefault() {
        assertTrue(ThreatIntelNetworkPolicy.DEFAULT_ENABLED)
        assertTrue(ThreatIntelNetworkPolicy.PREFERENCE_KEY.isNotBlank())
    }
}
