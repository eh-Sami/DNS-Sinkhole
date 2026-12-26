package com.example.websiteblocker

import org.junit.Assert.assertEquals
import org.junit.Test

class LocalVpnStateTest {

    @Test
    fun resolveRunState_stoppedWhenServiceInactive() {
        assertEquals(
            LocalVpnService.RunState.STOPPED,
            LocalVpnService.resolveRunState(serviceActive = false, isUnlocked = true, hasInternet = true)
        )
        assertEquals(
            LocalVpnService.RunState.STOPPED,
            LocalVpnService.resolveRunState(serviceActive = false, isUnlocked = false, hasInternet = false)
        )
        assertEquals(
            LocalVpnService.RunState.STOPPED,
            LocalVpnService.resolveRunState(serviceActive = false, isUnlocked = true, hasInternet = false)
        )
        assertEquals(
            LocalVpnService.RunState.STOPPED,
            LocalVpnService.resolveRunState(serviceActive = false, isUnlocked = false, hasInternet = true)
        )
    }

    @Test
    fun resolveRunState_activeOnlyWhenUnlockedAndOnline() {
        assertEquals(
            LocalVpnService.RunState.ACTIVE,
            LocalVpnService.resolveRunState(serviceActive = true, isUnlocked = true, hasInternet = true)
        )
    }

    @Test
    fun resolveRunState_pausedStatesReflectExactReason() {
        assertEquals(
            LocalVpnService.RunState.PAUSED_LOCKED,
            LocalVpnService.resolveRunState(serviceActive = true, isUnlocked = false, hasInternet = true)
        )
        assertEquals(
            LocalVpnService.RunState.PAUSED_OFFLINE,
            LocalVpnService.resolveRunState(serviceActive = true, isUnlocked = true, hasInternet = false)
        )
        assertEquals(
            LocalVpnService.RunState.PAUSED_BOTH,
            LocalVpnService.resolveRunState(serviceActive = true, isUnlocked = false, hasInternet = false)
        )
    }
}
