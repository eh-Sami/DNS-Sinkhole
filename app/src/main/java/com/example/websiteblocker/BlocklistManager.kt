package com.example.websiteblocker

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

object BlocklistManager {
    private const val PREFS_NAME = "blocklist_prefs"
    private const val KEY_BLOCKED_DOMAINS = "blocked_domains"
    private const val KEY_BLOCKING_ENABLED = "blocking_enabled"

    private val defaultDomains = setOf(
        "facebook.com",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
        "doubleclick.net"
    )

    @Volatile
    private var sharedPreferences: SharedPreferences? = null

    // Immutable snapshot for lock-free, thread-safe reads from the VPN hot path
    @Volatile
    private var blockedSet: Set<String> = emptySet()

    @Volatile
    private var blockingEnabled: Boolean = true

    // Incremented whenever rules or enabled state change so DNS cache can invalidate immediately
    private val _rulesVersion = AtomicInteger(0)
    val rulesVersion: Int
        get() = _rulesVersion.get()

    private val _blockedDomainsFlow = MutableStateFlow<List<String>>(emptyList())
    val blockedDomainsFlow: StateFlow<List<String>> = _blockedDomainsFlow.asStateFlow()

    private val _blockingEnabledFlow = MutableStateFlow(true)
    val blockingEnabledFlow: StateFlow<Boolean> = _blockingEnabledFlow.asStateFlow()

    fun init(context: Context) {
        if (sharedPreferences != null) return
        synchronized(this) {
            if (sharedPreferences != null) return
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            sharedPreferences = prefs

            val saved = prefs.getStringSet(KEY_BLOCKED_DOMAINS, null)
            val normalizedInitial = (saved ?: defaultDomains)
                .mapNotNull { DnsPacketUtils.normalizeDomain(it) }
                .toSet()

            blockedSet = normalizedInitial
            _blockedDomainsFlow.value = normalizedInitial.sorted()

            blockingEnabled = prefs.getBoolean(KEY_BLOCKING_ENABLED, true)
            _blockingEnabledFlow.value = blockingEnabled
            _rulesVersion.incrementAndGet()
        }
    }

    fun getBlockedDomains(): Set<String> = blockedSet

    fun isBlockingEnabled(): Boolean = blockingEnabled

    fun setBlockingEnabled(enabled: Boolean) {
        if (blockingEnabled == enabled) return
        synchronized(this) {
            if (blockingEnabled == enabled) return
            blockingEnabled = enabled
            sharedPreferences?.edit()?.putBoolean(KEY_BLOCKING_ENABLED, enabled)?.apply()
            _blockingEnabledFlow.value = enabled
            _rulesVersion.incrementAndGet()
        }
    }

    /**
     * Normalizes and adds a domain to the blocklist.
     * Returns the normalized domain if added, or null if invalid.
     */
    fun addDomain(rawDomain: String): String? {
        val cleanDomain = DnsPacketUtils.normalizeDomain(rawDomain) ?: return null
        synchronized(this) {
            if (!blockedSet.contains(cleanDomain)) {
                val updated = HashSet(blockedSet).apply { add(cleanDomain) }.toSet()
                persistLocked(updated)
            }
        }
        return cleanDomain
    }

    fun removeDomain(domain: String): Boolean {
        val cleanDomain = domain.trim().lowercase(Locale.ROOT).trimEnd('.')
        synchronized(this) {
            if (!blockedSet.contains(cleanDomain)) return false
            val updated = HashSet(blockedSet).apply { remove(cleanDomain) }.toSet()
            persistLocked(updated)
            return true
        }
    }

    /**
     * Lock-free blocklist lookup for the VPN hot path.
     * Expects [domain] to be lowercased without a trailing dot (as returned by DnsPacketUtils).
     */
    fun isBlocked(domain: String): Boolean {
        if (!blockingEnabled) return false
        val snapshot = blockedSet
        if (snapshot.isEmpty()) return false

        val normalized = if (domain.endsWith('.')) {
            domain.lowercase(Locale.ROOT).trimEnd('.')
        } else {
            domain
        }

        var current = normalized
        if (snapshot.contains(current)) return true

        var dotIndex = current.indexOf('.')
        while (dotIndex != -1) {
            current = current.substring(dotIndex + 1)
            if (snapshot.contains(current)) return true
            dotIndex = current.indexOf('.')
        }
        return false
    }

    private fun persistLocked(updated: Set<String>) {
        blockedSet = updated
        // Always pass a fresh immutable Set copy to SharedPreferences.putStringSet()
        sharedPreferences?.edit()?.putStringSet(KEY_BLOCKED_DOMAINS, HashSet(updated))?.apply()
        _blockedDomainsFlow.value = updated.sorted()
        _rulesVersion.incrementAndGet()
    }
}
