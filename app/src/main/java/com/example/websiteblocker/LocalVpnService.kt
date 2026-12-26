package com.example.websiteblocker

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import android.util.LruCache
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class LocalVpnService : VpnService() {

    enum class RunState {
        STOPPED,
        ACTIVE,
        PAUSED_LOCKED,
        PAUSED_OFFLINE,
        PAUSED_BOTH
    }

    data class DnsStats(
        val blocked: Long = 0L,
        val cached: Long = 0L,
        val forwarded: Long = 0L
    ) {
        val total: Long
            get() = blocked + cached + forwarded
    }

    private class CacheEntry(
        val responseBytes: ByteArray,
        val expiryElapsedMs: Long
    )

    private class PendingQuery(
        val originalTxId: Int,
        val cacheKey: String,
        val rulesVersion: Int,
        val isIpv6: Boolean,
        val clientIp: ByteArray,
        val dnsServerIp: ByteArray,
        val clientPort: Int,
        val dnsServerPort: Int,
        val createdElapsedMs: Long
    )

    companion object {
        private const val TAG = "LocalVpnService"
        private const val NOTIFICATION_ID = 1001
        private const val CHANNEL_ID = "vpn_channel"
        const val ACTION_STOP_VPN = "ACTION_STOP_VPN"

        // Dummy IPs for local DNS interception
        private const val VPN_IPV4_CLIENT = "10.0.0.1"
        private const val VPN_IPV4_DNS = "10.0.0.2"
        private const val VPN_IPV6_CLIENT = "fc00::1"
        private const val VPN_IPV6_DNS = "fc00::2"

        private const val DNS_PORT = 53
        private const val IP_PROTOCOL_UDP = 17
        private const val IPV6_HEADER_LENGTH = 40
        private const val UDP_HEADER_LENGTH = 8

        private const val BLOCKED_CACHE_TTL_MS = 300_000L // 5 min; evicted immediately on rule change
        private const val PENDING_TIMEOUT_MS = 5_000L
        private const val MAX_CACHE_ENTRIES = 1024
        private const val PRUNE_THRESHOLD = 32
        private const val MAX_CONSECUTIVE_READ_ERRORS = 5
        private const val SOCKET_RECREATE_COOLDOWN_MS = 1_000L

        private val UPSTREAM_DNS_ADDR: InetAddress = InetAddress.getByAddress(byteArrayOf(8, 8, 8, 8))

        private val _isRunningState = MutableStateFlow(false)
        val isRunningState: StateFlow<Boolean> = _isRunningState.asStateFlow()

        private val _runState = MutableStateFlow(RunState.STOPPED)
        val runState: StateFlow<RunState> = _runState.asStateFlow()

        internal fun resolveRunState(
            serviceActive: Boolean,
            isUnlocked: Boolean,
            hasInternet: Boolean
        ): RunState = when {
            !serviceActive -> RunState.STOPPED
            !isUnlocked && !hasInternet -> RunState.PAUSED_BOTH
            !isUnlocked -> RunState.PAUSED_LOCKED
            !hasInternet -> RunState.PAUSED_OFFLINE
            else -> RunState.ACTIVE
        }

        private val blockedCount = AtomicLong(0L)
        private val cachedCount = AtomicLong(0L)
        private val forwardedCount = AtomicLong(0L)

        fun getStats(): DnsStats = DnsStats(
            blocked = blockedCount.get(),
            cached = cachedCount.get(),
            forwarded = forwardedCount.get()
        )

        private fun resetStats() {
            blockedCount.set(0L)
            cachedCount.set(0L)
            forwardedCount.set(0L)
        }
    }

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile
    private var vpnOutputStream: FileOutputStream? = null
    @Volatile
    private var upstreamSocket: DatagramSocket? = null
    @Volatile
    private var vpnThread: Thread? = null
    @Volatile
    private var upstreamReaderThread: Thread? = null

    private val isServiceActive = AtomicBoolean(false)
    private val isRunning = AtomicBoolean(false)
    private val stateLock = Any()
    private val writeLock = Any()
    private val socketLock = Any()
    @Volatile
    private var lastSocketRecreateMs: Long = 0L
    private val nextUpstreamTxId = AtomicInteger(1)
    private val pendingQueries = ConcurrentHashMap<Int, PendingQuery>()

    private val validatedNetworks = ConcurrentHashMap.newKeySet<Network>()
    @Volatile
    private var hasInternetConnection: Boolean = false
    @Volatile
    private var isDeviceUnlocked: Boolean = false
    @Volatile
    private var isScreenReceiverRegistered: Boolean = false
    @Volatile
    private var isNetworkCallbackRegistered: Boolean = false

    private val mainHandler = Handler(Looper.getMainLooper())
    private var unlockCheckIndex = 0
    private val unlockCheckDelaysMs = longArrayOf(350L, 650L, 1_000L, 1_500L, 2_000L)
    private val unlockCheckRunnable: Runnable = Runnable {
        if (!isServiceActive.get()) return@Runnable
        val unlocked = computeIsDeviceUnlocked()
        if (unlocked) {
            isDeviceUnlocked = true
            evaluateAndApplyState()
            return@Runnable
        }
        val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
        if (powerManager?.isInteractive == false) {
            return@Runnable
        }
        scheduleNextUnlockCheck()
    }

    private fun scheduleUnlockChecks() {
        cancelUnlockChecks()
        unlockCheckIndex = 0
        scheduleNextUnlockCheck()
    }

    private fun scheduleNextUnlockCheck() {
        if (unlockCheckIndex >= unlockCheckDelaysMs.size) return
        val delayMs = unlockCheckDelaysMs[unlockCheckIndex++]
        mainHandler.postDelayed(unlockCheckRunnable, delayMs)
    }

    private fun cancelUnlockChecks() {
        mainHandler.removeCallbacks(unlockCheckRunnable)
        unlockCheckIndex = 0
    }

    private val screenStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (!isServiceActive.get()) return
            when (intent?.action) {
                Intent.ACTION_USER_PRESENT -> {
                    cancelUnlockChecks()
                    val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
                    // ACTION_USER_PRESENT explicitly signals unlock; don't lose a race if isKeyguardLocked lags behind.
                    isDeviceUnlocked = powerManager?.isInteractive ?: true
                    evaluateAndApplyState()
                }
                Intent.ACTION_SCREEN_ON -> {
                    val unlocked = computeIsDeviceUnlocked()
                    isDeviceUnlocked = unlocked
                    evaluateAndApplyState()
                    if (unlocked) {
                        cancelUnlockChecks()
                    } else {
                        // Fallback for Face Unlock / biometric OEMs that delay or omit ACTION_USER_PRESENT.
                        scheduleUnlockChecks()
                    }
                }
                Intent.ACTION_SCREEN_OFF -> {
                    cancelUnlockChecks()
                    isDeviceUnlocked = false
                    evaluateAndApplyState()
                }
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            validatedNetworks.add(network)
            if (!hasInternetConnection) {
                hasInternetConnection = true
                evaluateAndApplyState()
            }
        }

        override fun onLost(network: Network) {
            validatedNetworks.remove(network)
            val online = validatedNetworks.isNotEmpty()
            if (hasInternetConnection != online) {
                hasInternetConnection = online
                evaluateAndApplyState()
            }
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val isValidated = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            if (isValidated) {
                validatedNetworks.add(network)
            } else {
                validatedNetworks.remove(network)
            }
            val online = validatedNetworks.isNotEmpty()
            if (hasInternetConnection != online) {
                hasInternetConnection = online
                evaluateAndApplyState()
            }
        }
    }

    private val dnsCache = LruCache<String, CacheEntry>(MAX_CACHE_ENTRIES)
    @Volatile
    private var lastRulesVersion: Int = -1

    override fun onCreate() {
        super.onCreate()
        BlocklistManager.init(applicationContext)
        lastRulesVersion = BlocklistManager.rulesVersion
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP_VPN) {
            stopVpnAndSelf()
            return START_NOT_STICKY
        }

        if (isServiceActive.get()) {
            evaluateAndApplyState()
            return START_STICKY
        }

        resetStats()
        isServiceActive.set(true)
        _isRunningState.value = true

        // Snapshot current conditions before bringing up watchers
        isDeviceUnlocked = computeIsDeviceUnlocked()
        hasInternetConnection = computeHasValidatedInternet()
        val initialState = resolveRunState(
            serviceActive = true,
            isUnlocked = isDeviceUnlocked,
            hasInternet = hasInternetConnection
        )
        _runState.value = initialState
        startForegroundNotification(initialState)
        registerWatchers()
        evaluateAndApplyState()
        return START_STICKY
    }

    override fun onRevoke() {
        stopVpnAndSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        isServiceActive.set(false)
        unregisterWatchers()
        _isRunningState.value = false
        _runState.value = RunState.STOPPED
        stopVpn()
        super.onDestroy()
    }

    private fun stopVpnAndSelf() {
        synchronized(stateLock) {
            isServiceActive.set(false)
            unregisterWatchers()
            _isRunningState.value = false
            _runState.value = RunState.STOPPED
            stopVpn()
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    private fun computeIsDeviceUnlocked(): Boolean {
        val powerManager = getSystemService(Context.POWER_SERVICE) as? PowerManager
        val keyguardManager = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isInteractive = powerManager?.isInteractive ?: true
        val isLocked = keyguardManager?.isKeyguardLocked ?: false
        return isInteractive && !isLocked
    }

    private fun computeHasValidatedInternet(): Boolean {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
        val activeNetwork = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(activeNetwork) ?: return false
        val valid = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        if (valid) {
            validatedNetworks.add(activeNetwork)
        }
        return valid
    }

    private fun registerWatchers() {
        if (!isScreenReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_USER_PRESENT)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(screenStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(screenStateReceiver, filter)
            }
            isScreenReceiverRegistered = true
        }

        if (!isNetworkCallbackRegistered) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                val request = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                try {
                    cm.registerNetworkCallback(request, networkCallback)
                    isNetworkCallbackRegistered = true
                } catch (e: Exception) {
                    Log.e(TAG, "Failed to register network callback", e)
                }
            }
        }
    }

    private fun unregisterWatchers() {
        cancelUnlockChecks()
        if (isScreenReceiverRegistered) {
            try {
                unregisterReceiver(screenStateReceiver)
            } catch (_: IllegalArgumentException) {
            }
            isScreenReceiverRegistered = false
        }

        if (isNetworkCallbackRegistered) {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                try {
                    cm.unregisterNetworkCallback(networkCallback)
                } catch (_: IllegalArgumentException) {
                }
            }
            isNetworkCallbackRegistered = false
        }
        validatedNetworks.clear()
    }

    private fun evaluateAndApplyState() {
        val stateToNotify: RunState?
        synchronized(stateLock) {
            val target = resolveRunState(
                serviceActive = isServiceActive.get(),
                isUnlocked = isDeviceUnlocked,
                hasInternet = hasInternetConnection
            )
            val previous = _runState.value
            _runState.value = target
            stateToNotify = if (target != previous) target else null

            when (target) {
                RunState.ACTIVE -> {
                    if (!isRunning.get()) {
                        Log.i(TAG, "Device unlocked & online — starting VPN tunnel")
                        startVpn()
                    }
                }
                RunState.PAUSED_LOCKED,
                RunState.PAUSED_OFFLINE,
                RunState.PAUSED_BOTH -> {
                    if (isRunning.get()) {
                        Log.i(TAG, "Pausing VPN tunnel ($target)")
                        stopVpn()
                    }
                }
                RunState.STOPPED -> {
                    if (isRunning.get()) {
                        stopVpn()
                    }
                }
            }
        }

        if (stateToNotify != null && isServiceActive.get()) {
            updateForegroundNotification(stateToNotify)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Local DNS Sinkhole",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Filters DNS queries locally on this device"
                setShowBadge(false)
            }
            val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            notificationManager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(state: RunState): Notification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LocalVpnService::class.java).apply { action = ACTION_STOP_VPN },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val (title, text) = when (state) {
            RunState.ACTIVE -> "DNS Sinkhole active" to "Filtering DNS locally on-device"
            RunState.PAUSED_LOCKED -> "DNS Sinkhole paused" to "Device is locked · will resume on unlock"
            RunState.PAUSED_OFFLINE -> "DNS Sinkhole paused" to "No internet · will resume when online"
            RunState.PAUSED_BOTH -> "DNS Sinkhole paused" to "Locked & offline · waiting to resume"
            RunState.STOPPED -> "DNS Sinkhole stopped" to "Protection is off"
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openAppIntent)
            .addAction(0, "Stop", stopIntent)
            .setOngoing(true)
            .setSilent(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .build()
    }

    private fun startForegroundNotification(initialState: RunState) {
        ensureNotificationChannel()
        val notification = buildNotification(initialState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateForegroundNotification(state: RunState) {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        notificationManager.notify(NOTIFICATION_ID, buildNotification(state))
    }

    private fun startVpn() {
        stopVpn()
        isRunning.set(true)
        val thread = Thread({ runVpn() }, "LocalVpnThread")
        vpnThread = thread
        thread.start()
    }

    private fun stopVpn() {
        isRunning.set(false)
        pendingQueries.clear()

        val oldVpnThread = vpnThread
        vpnThread = null
        oldVpnThread?.interrupt()

        synchronized(socketLock) {
            val oldReaderThread = upstreamReaderThread
            upstreamReaderThread = null
            oldReaderThread?.interrupt()

            try {
                upstreamSocket?.close()
            } catch (_: Exception) {
            }
            upstreamSocket = null
        }

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        vpnOutputStream = null
    }

    /**
     * Recreates and re-protects the single reusable upstream UDP socket (e.g. after a
     * Wi-Fi <-> cellular handoff or socket error). Throttled to avoid thrashing.
     */
    private fun recreateUpstreamSocket(failedSocket: DatagramSocket?): DatagramSocket? {
        synchronized(socketLock) {
            if (!isRunning.get()) return null
            // If another thread already replaced the failed socket, reuse it
            val current = upstreamSocket
            if (current != null && !current.isClosed && current !== failedSocket) {
                return current
            }
            val now = SystemClock.elapsedRealtime()
            if (failedSocket != null && now - lastSocketRecreateMs < SOCKET_RECREATE_COOLDOWN_MS) {
                return if (current != null && !current.isClosed) current else null
            }
            lastSocketRecreateMs = now

            val oldReader = upstreamReaderThread
            upstreamReaderThread = null
            oldReader?.interrupt()
            try {
                current?.close()
            } catch (_: Exception) {
            }
            upstreamSocket = null

            val newSocket = try {
                DatagramSocket()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to create upstream DNS socket", e)
                return null
            }
            if (!protect(newSocket)) {
                Log.e(TAG, "Failed to protect upstream DNS socket")
                newSocket.close()
                return null
            }
            upstreamSocket = newSocket

            val reader = Thread({ runUpstreamReader(newSocket) }, "DnsUpstreamReader").apply {
                isDaemon = true
            }
            upstreamReaderThread = reader
            reader.start()
            return newSocket
        }
    }

    private fun runVpn() {
        val currentThread = Thread.currentThread()
        try {
            val builder = Builder()
                .setSession("DnsSinkhole")
                // Only route the dummy DNS IPs through the VPN; all other traffic uses the normal network.
                .addAddress(VPN_IPV4_CLIENT, 32)
                .addDnsServer(VPN_IPV4_DNS)
                .addRoute(VPN_IPV4_DNS, 32)
                .addAddress(VPN_IPV6_CLIENT, 128)
                .addDnsServer(VPN_IPV6_DNS)
                .addRoute(VPN_IPV6_DNS, 128)

            val established = builder.establish()
            if (established == null) {
                Log.e(TAG, "Failed to establish VPN interface")
                return
            }
            vpnInterface = established

            // Open and protect a single reusable upstream UDP socket (1 Binder IPC per session instead of per query)
            if (recreateUpstreamSocket(null) == null) {
                return
            }

            val fd = established.fileDescriptor
            val inputStream = FileInputStream(fd)
            vpnOutputStream = FileOutputStream(fd)

            val packetBuffer = ByteArray(4096)
            while (isRunning.get() && !currentThread.isInterrupted) {
                val bytesRead = inputStream.read(packetBuffer)
                if (bytesRead > 0) {
                    processPacket(packetBuffer, bytesRead)
                }
            }
        } catch (_: InterruptedException) {
            // Expected on shutdown
        } catch (e: Exception) {
            if (isRunning.get()) {
                Log.e(TAG, "Exception in VPN run loop", e)
            }
        } finally {
            // Only tear down the service if this tunnel exited unexpectedly (not a deliberate pause)
            if (vpnThread === currentThread && isRunning.get()) {
                stopVpnAndSelf()
            }
        }
    }

    private fun runUpstreamReader(socket: DatagramSocket) {
        val receiveBuffer = ByteArray(4096)
        val packet = DatagramPacket(receiveBuffer, receiveBuffer.size)
        var consecutiveErrors = 0

        while (isRunning.get() && !Thread.currentThread().isInterrupted && !socket.isClosed) {
            try {
                packet.length = receiveBuffer.size
                socket.receive(packet)
                consecutiveErrors = 0

                val len = packet.length
                if (len < 12) continue

                val upstreamTxId = DnsPacketUtils.readUInt16(receiveBuffer, 0)
                val pending = pendingQueries.remove(upstreamTxId) ?: continue

                val responseBytes = receiveBuffer.copyOf(len)

                // Only cache complete NOERROR/NXDOMAIN responses generated under the current rule set
                if (DnsPacketUtils.isCacheableDnsResponse(responseBytes, len) &&
                    pending.rulesVersion == BlocklistManager.rulesVersion
                ) {
                    val ttlSeconds = DnsPacketUtils.extractMinTtlSeconds(
                        payload = responseBytes,
                        length = len,
                        fallbackSeconds = 300L,
                        minSeconds = 60L,
                        maxSeconds = 3600L
                    )
                    val expiry = SystemClock.elapsedRealtime() + (ttlSeconds * 1000L)
                    // Store with the exact wire response (TX ID gets rewritten on cache hit)
                    dnsCache.put(pending.cacheKey, CacheEntry(responseBytes, expiry))
                }

                // Restore client's original transaction ID before replying
                val clientResponse = responseBytes.copyOf()
                clientResponse[0] = (pending.originalTxId ushr 8).toByte()
                clientResponse[1] = (pending.originalTxId and 0xFF).toByte()

                sendDnsResponse(
                    isIpv6 = pending.isIpv6,
                    srcIp = pending.dnsServerIp,
                    dstIp = pending.clientIp,
                    srcPort = pending.dnsServerPort,
                    dstPort = pending.clientPort,
                    payload = clientResponse
                )
            } catch (_: Exception) {
                if (!isRunning.get() || socket.isClosed || Thread.currentThread().isInterrupted) break
                consecutiveErrors++
                if (consecutiveErrors >= MAX_CONSECUTIVE_READ_ERRORS) {
                    Log.w(TAG, "Too many upstream DNS read errors; closing socket for recovery")
                    try {
                        socket.close()
                    } catch (_: Exception) {
                    }
                    break
                }
                // Back off so a failing socket can never busy-spin a CPU core
                try {
                    Thread.sleep(minOf(50L * consecutiveErrors, 500L))
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }

    private fun processPacket(packetData: ByteArray, length: Int) {
        if (length < 28) return

        val firstByte = packetData[0].toInt() and 0xFF
        val ipVersion = firstByte ushr 4

        if (ipVersion == 4) {
            val ipHeaderLength = (firstByte and 0x0F) * 4
            if (ipHeaderLength < 20 || length < ipHeaderLength + UDP_HEADER_LENGTH) return
            if ((packetData[9].toInt() and 0xFF) != IP_PROTOCOL_UDP) return

            val dstPort = DnsPacketUtils.readUInt16(packetData, ipHeaderLength + 2)
            if (dstPort != DNS_PORT) return

            val udpLength = DnsPacketUtils.readUInt16(packetData, ipHeaderLength + 4)
            val dnsOffset = ipHeaderLength + UDP_HEADER_LENGTH
            val dnsLength = udpLength - UDP_HEADER_LENGTH
            if (dnsLength <= 0 || dnsOffset + dnsLength > length) return

            val srcPort = DnsPacketUtils.readUInt16(packetData, ipHeaderLength)
            val srcIp = packetData.copyOfRange(12, 16)
            val dstIp = packetData.copyOfRange(16, 20)
            val dnsPayload = packetData.copyOfRange(dnsOffset, dnsOffset + dnsLength)

            handleDnsQuery(
                isIpv6 = false,
                clientIp = srcIp,
                dnsServerIp = dstIp,
                clientPort = srcPort,
                dnsServerPort = dstPort,
                dnsPayload = dnsPayload
            )
        } else if (ipVersion == 6) {
            if (length < IPV6_HEADER_LENGTH + UDP_HEADER_LENGTH) return
            // Next Header byte is at offset 6
            if ((packetData[6].toInt() and 0xFF) != IP_PROTOCOL_UDP) return

            val dstPort = DnsPacketUtils.readUInt16(packetData, IPV6_HEADER_LENGTH + 2)
            if (dstPort != DNS_PORT) return

            val udpLength = DnsPacketUtils.readUInt16(packetData, IPV6_HEADER_LENGTH + 4)
            val dnsOffset = IPV6_HEADER_LENGTH + UDP_HEADER_LENGTH
            val dnsLength = udpLength - UDP_HEADER_LENGTH
            if (dnsLength <= 0 || dnsOffset + dnsLength > length) return

            val srcPort = DnsPacketUtils.readUInt16(packetData, IPV6_HEADER_LENGTH)
            val srcIp = packetData.copyOfRange(8, 24)
            val dstIp = packetData.copyOfRange(24, 40)
            val dnsPayload = packetData.copyOfRange(dnsOffset, dnsOffset + dnsLength)

            handleDnsQuery(
                isIpv6 = true,
                clientIp = srcIp,
                dnsServerIp = dstIp,
                clientPort = srcPort,
                dnsServerPort = dstPort,
                dnsPayload = dnsPayload
            )
        }
    }

    private fun handleDnsQuery(
        isIpv6: Boolean,
        clientIp: ByteArray,
        dnsServerIp: ByteArray,
        clientPort: Int,
        dnsServerPort: Int,
        dnsPayload: ByteArray
    ) {
        // Invalidate cache immediately when blocklist rules or global toggle changed
        val currentRulesVersion = BlocklistManager.rulesVersion
        if (currentRulesVersion != lastRulesVersion) {
            lastRulesVersion = currentRulesVersion
            dnsCache.evictAll()
        }

        val question = DnsPacketUtils.parseDnsQuestion(dnsPayload) ?: return
        val cacheKey = "${question.domain}|${question.qtype}"
        val now = SystemClock.elapsedRealtime()

        // 1. Check cache first (handles both allowed and negative/blocked entries)
        val cached = dnsCache.get(cacheKey)
        if (cached != null && now < cached.expiryElapsedMs) {
            val responseBytes = cached.responseBytes.copyOf()
            responseBytes[0] = (question.transactionId ushr 8).toByte()
            responseBytes[1] = (question.transactionId and 0xFF).toByte()

            cachedCount.incrementAndGet()
            sendDnsResponse(isIpv6, dnsServerIp, clientIp, dnsServerPort, clientPort, responseBytes)
            return
        }

        // 2. Check blocklist
        if (BlocklistManager.isBlocked(question.domain)) {
            val nxResponse = DnsPacketUtils.buildNxDomainResponse(dnsPayload, question)
            dnsCache.put(cacheKey, CacheEntry(nxResponse, now + BLOCKED_CACHE_TTL_MS))

            blockedCount.incrementAndGet()
            sendDnsResponse(isIpv6, dnsServerIp, clientIp, dnsServerPort, clientPort, nxResponse)
            return
        }

        // 3. Forward uncached allowed query over the single reusable protected UDP socket
        forwardDnsQuery(
            cacheKey = cacheKey,
            rulesVersion = currentRulesVersion,
            originalTxId = question.transactionId,
            isIpv6 = isIpv6,
            clientIp = clientIp,
            dnsServerIp = dnsServerIp,
            clientPort = clientPort,
            dnsServerPort = dnsServerPort,
            dnsPayload = dnsPayload,
            nowElapsedMs = now
        )
    }

    private fun forwardDnsQuery(
        cacheKey: String,
        rulesVersion: Int,
        originalTxId: Int,
        isIpv6: Boolean,
        clientIp: ByteArray,
        dnsServerIp: ByteArray,
        clientPort: Int,
        dnsServerPort: Int,
        dnsPayload: ByteArray,
        nowElapsedMs: Long
    ) {
        var socket = upstreamSocket
        if (socket == null || socket.isClosed) {
            socket = recreateUpstreamSocket(socket) ?: return
        }

        // Lazily prune expired pending entries when map grows (no idle timer thread)
        if (pendingQueries.size > PRUNE_THRESHOLD) {
            val it = pendingQueries.entries.iterator()
            while (it.hasNext()) {
                val entry = it.next()
                if (nowElapsedMs - entry.value.createdElapsedMs > PENDING_TIMEOUT_MS) {
                    it.remove()
                }
            }
        }

        // Avoid overwriting an active in-flight query if the 16-bit TX ID wraps around
        var upstreamTxId = nextUpstreamTxId.getAndIncrement() and 0xFFFF
        var attempts = 0
        while (pendingQueries.containsKey(upstreamTxId) && attempts < 8) {
            upstreamTxId = nextUpstreamTxId.getAndIncrement() and 0xFFFF
            attempts++
        }

        val outgoing = dnsPayload.copyOf()
        outgoing[0] = (upstreamTxId ushr 8).toByte()
        outgoing[1] = (upstreamTxId and 0xFF).toByte()

        pendingQueries[upstreamTxId] = PendingQuery(
            originalTxId = originalTxId,
            cacheKey = cacheKey,
            rulesVersion = rulesVersion,
            isIpv6 = isIpv6,
            clientIp = clientIp,
            dnsServerIp = dnsServerIp,
            clientPort = clientPort,
            dnsServerPort = dnsServerPort,
            createdElapsedMs = nowElapsedMs
        )

        try {
            val requestPacket = DatagramPacket(outgoing, outgoing.size, UPSTREAM_DNS_ADDR, DNS_PORT)
            socket.send(requestPacket)
            forwardedCount.incrementAndGet()
        } catch (e: Exception) {
            pendingQueries.remove(upstreamTxId)
            if (isRunning.get()) {
                Log.w(TAG, "Error forwarding DNS query; recreating upstream socket", e)
                recreateUpstreamSocket(socket)
            }
        }
    }

    private fun sendDnsResponse(
        isIpv6: Boolean,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ) {
        val packet = if (isIpv6) {
            DnsPacketUtils.buildIpv6UdpPacket(srcIp, dstIp, srcPort, dstPort, payload)
        } else {
            DnsPacketUtils.buildIpv4UdpPacket(srcIp, dstIp, srcPort, dstPort, payload)
        }

        synchronized(writeLock) {
            try {
                vpnOutputStream?.write(packet)
            } catch (e: Exception) {
                if (isRunning.get()) {
                    Log.w(TAG, "Error writing packet to VPN TUN interface", e)
                }
            }
            Unit
        }
    }
}
