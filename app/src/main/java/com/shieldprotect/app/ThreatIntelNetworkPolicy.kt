package com.shieldprotect.app

/**
 * App-level gate for the only network feature currently implemented:
 * a user-triggered MalwareBazaar indicator refresh.
 */
internal object ThreatIntelNetworkPolicy {
    const val PREFERENCE_KEY = "threat_intel_network_enabled"
    const val DEFAULT_ENABLED = true
    const val API_HOST = "mb-api.abuse.ch"

    fun canStartManualSync(enabled: Boolean): Boolean = enabled
}
