package com.shieldprotect.app

import org.junit.Assert.assertEquals
import org.junit.Test

class FullScanProgressMathTest {
    @Test
    fun emptyScanIsCompletedWithoutDivisionByZero() {
        assertEquals(100, FullScanProgressMath.percent(0, 0))
        assertEquals(100, FullScanProgressMath.percent(0, -1))
    }

    @Test
    fun percentageUsesCompletedObjectsAndRoundsDown() {
        assertEquals(0, FullScanProgressMath.percent(0, 9))
        assertEquals(11, FullScanProgressMath.percent(1, 9))
        assertEquals(55, FullScanProgressMath.percent(5, 9))
        assertEquals(100, FullScanProgressMath.percent(9, 9))
    }

    @Test
    fun completedCountIsClampedToTheTotal() {
        assertEquals(0, FullScanProgressMath.percent(-4, 8))
        assertEquals(100, FullScanProgressMath.percent(12, 8))
    }
}
