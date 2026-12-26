package com.example.websiteblocker

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

// Neutral obsidian utility palette (OLED-friendly, low glare, zero neon clutter)
private val BgCanvas = Color(0xFF0E0F11)
private val BgSurface = Color(0xFF16181C)
private val BgInput = Color(0xFF1C1F25)
private val BorderSubtle = Color(0xFF24272D)
private val DividerHairline = Color(0xFF202328)

private val TextPrimary = Color(0xFFF3F4F6)
private val TextSecondary = Color(0xFF8B929E)
private val TextMuted = Color(0xFF5A616C)

private val StatusActive = Color(0xFF34C759)
private val StatusActiveBg = Color(0xFF132619)
private val StatusPaused = Color(0xFFE5A00D)
private val StatusPausedBg = Color(0xFF292110)
private val StatusOff = Color(0xFF6B7280)
private val StatusOffBg = Color(0xFF1C1F25)
private val ErrorColor = Color(0xFFEF4444)

private enum class ProtectionState {
    ACTIVE, PAUSED, OFF
}

@Composable
fun MainScreen(
    onToggleVpn: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val isVpnRunning by LocalVpnService.isRunningState.collectAsState()
    val vpnRunState by LocalVpnService.runState.collectAsState()
    val blockedDomains by BlocklistManager.blockedDomainsFlow.collectAsState()
    val isBlockingEnabled by BlocklistManager.blockingEnabledFlow.collectAsState()

    val protectionState = when {
        !isVpnRunning || vpnRunState == LocalVpnService.RunState.STOPPED -> ProtectionState.OFF
        vpnRunState != LocalVpnService.RunState.ACTIVE -> ProtectionState.PAUSED
        !isBlockingEnabled -> ProtectionState.PAUSED
        else -> ProtectionState.ACTIVE
    }

    var stats by remember { mutableStateOf(LocalVpnService.getStats()) }
    var newDomainInput by remember { mutableStateOf("") }
    var inputError by remember { mutableStateOf<String?>(null) }
    var searchQuery by remember { mutableStateOf("") }

    val focusManager = LocalFocusManager.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val snackbarHostState = remember { SnackbarHostState() }
    val coroutineScope = rememberCoroutineScope()

    // Lifecycle-aware stats polling: runs only while UI is visible and VPN is active (0% background drain)
    LaunchedEffect(lifecycleOwner, isVpnRunning) {
        stats = LocalVpnService.getStats()
        if (!isVpnRunning) return@LaunchedEffect
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                stats = LocalVpnService.getStats()
                delay(2_000L)
            }
        }
    }

    val filteredDomains = remember(blockedDomains, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) blockedDomains else blockedDomains.filter { it.contains(q) }
    }

    val submitDomain: () -> Unit = {
        val raw = newDomainInput.trim()
        if (raw.isEmpty()) {
            inputError = null
        } else {
            val normalized = BlocklistManager.addDomain(raw)
            if (normalized != null) {
                newDomainInput = ""
                inputError = null
                focusManager.clearFocus()
            } else {
                inputError = "Enter a valid domain (e.g. example.com)"
            }
        }
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .background(BgCanvas),
        containerColor = BgCanvas,
        snackbarHost = {
            SnackbarHost(hostState = snackbarHostState) { data ->
                Snackbar(
                    snackbarData = data,
                    containerColor = BgInput,
                    contentColor = TextPrimary,
                    actionColor = StatusActive,
                    shape = RoundedCornerShape(10.dp)
                )
            }
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // 1. Minimal header
            item {
                TopHeader(state = protectionState)
            }

            // 2. Primary protection control panel
            item {
                ProtectionCard(
                    state = protectionState,
                    vpnRunState = vpnRunState,
                    isVpnRunning = isVpnRunning,
                    isBlockingEnabled = isBlockingEnabled,
                    onToggleVpn = { onToggleVpn(!isVpnRunning) },
                    onToggleFiltering = { BlocklistManager.setBlockingEnabled(it) }
                )
            }

            // 3. Session DNS telemetry strip
            item {
                StatsStrip(stats = stats)
            }

            // 4. Add domain panel
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 2.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "BLOCKLIST",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            letterSpacing = 1.sp,
                            color = TextSecondary
                        )
                        Text(
                            text = "${blockedDomains.size} ${if (blockedDomains.size == 1) "domain" else "domains"}",
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            color = TextMuted
                        )
                    }

                    AddDomainBar(
                        value = newDomainInput,
                        errorMessage = inputError,
                        onValueChange = {
                            newDomainInput = it
                            if (inputError != null) inputError = null
                        },
                        onSubmit = submitDomain
                    )

                    if (blockedDomains.size > 5) {
                        SearchBarField(
                            query = searchQuery,
                            onQueryChange = { searchQuery = it }
                        )
                    }
                }
            }

            // 5. Grouped blocklist container
            item {
                BlocklistContainer(
                    domains = filteredDomains,
                    totalCount = blockedDomains.size,
                    searchQuery = searchQuery,
                    onRemove = { domain ->
                        if (BlocklistManager.removeDomain(domain)) {
                            coroutineScope.launch {
                                snackbarHostState.currentSnackbarData?.dismiss()
                                val result = snackbarHostState.showSnackbar(
                                    message = "Removed $domain",
                                    actionLabel = "Undo",
                                    duration = SnackbarDuration.Short
                                )
                                if (result == SnackbarResult.ActionPerformed) {
                                    BlocklistManager.addDomain(domain)
                                }
                            }
                        }
                    }
                )
            }

            // 6. Quiet footer
            item {
                Text(
                    text = "Local loopback VPN · DNS only · Zero third-party routing",
                    fontSize = 12.sp,
                    color = TextMuted,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 4.dp, bottom = 12.dp, start = 2.dp)
                )
            }
        }
    }
}

@Composable
private fun TopHeader(state: ProtectionState) {
    val (label, dotColor, pillBg) = when (state) {
        ProtectionState.ACTIVE -> Triple("PROTECTED", StatusActive, StatusActiveBg)
        ProtectionState.PAUSED -> Triple("PAUSED", StatusPaused, StatusPausedBg)
        ProtectionState.OFF -> Triple("OFF", StatusOff, StatusOffBg)
    }

    val animatedDot by animateColorAsState(dotColor, tween(180), label = "statusDot")
    val animatedBg by animateColorAsState(pillBg, tween(180), label = "statusBg")

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column {
            Text(
                text = "DNS Sinkhole",
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.4).sp,
                color = TextPrimary
            )
            Text(
                text = "10.0.0.2 · on-device resolver",
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = TextMuted,
                modifier = Modifier.padding(top = 2.dp)
            )
        }

        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(100.dp))
                .background(animatedBg)
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(animatedDot, CircleShape)
            )
            Text(
                text = label,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.6.sp,
                color = animatedDot
            )
        }
    }
}

@Composable
private fun ProtectionCard(
    state: ProtectionState,
    vpnRunState: LocalVpnService.RunState,
    isVpnRunning: Boolean,
    isBlockingEnabled: Boolean,
    onToggleVpn: () -> Unit,
    onToggleFiltering: (Boolean) -> Unit
) {
    val (title, subtitle) = when {
        state == ProtectionState.OFF ->
            "Protection is off" to "Start the local VPN to filter DNS requests on-device."
        vpnRunState == LocalVpnService.RunState.PAUSED_LOCKED ->
            "Paused · Device locked" to "Resumes automatically when you unlock your phone."
        vpnRunState == LocalVpnService.RunState.PAUSED_OFFLINE ->
            "Paused · No internet" to "Resumes automatically when connected to the internet."
        vpnRunState == LocalVpnService.RunState.PAUSED_BOTH ->
            "Paused · Locked & offline" to "Resumes when unlocked with an internet connection."
        !isBlockingEnabled ->
            "Filtering is paused" to "VPN is running, but all DNS queries are allowed."
        else ->
            "Protection is on" to "Active while unlocked and online (IPv4 & IPv6 DNS)."
    }

    val borderColor by animateColorAsState(
        targetValue = when (state) {
            ProtectionState.ACTIVE -> StatusActive.copy(alpha = 0.30f)
            ProtectionState.PAUSED -> StatusPaused.copy(alpha = 0.30f)
            ProtectionState.OFF -> BorderSubtle
        },
        animationSpec = tween(200),
        label = "cardBorder"
    )

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = BgSurface,
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text(
                text = title,
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.3).sp,
                color = TextPrimary
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = subtitle,
                fontSize = 14.sp,
                lineHeight = 20.sp,
                color = TextSecondary
            )

            Spacer(modifier = Modifier.height(20.dp))

            if (!isVpnRunning) {
                Button(
                    onClick = onToggleVpn,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TextPrimary,
                        contentColor = BgCanvas
                    ),
                    elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text(
                        text = "Start Protection",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            } else {
                OutlinedButton(
                    onClick = onToggleVpn,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BorderSubtle),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = BgInput,
                        contentColor = TextPrimary
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Text(
                        text = "Stop Protection",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }

            // Integrated rule pause/resume switch
            Spacer(modifier = Modifier.height(16.dp))
            Divider(color = DividerHairline, thickness = 1.dp)
            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleFiltering(!isBlockingEnabled) }
                    .padding(vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Filter rules",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = TextPrimary
                    )
                    Text(
                        text = if (isBlockingEnabled) "Enabled for subdomains too" else "Bypassing all rules",
                        fontSize = 12.sp,
                        color = TextMuted
                    )
                }

                Switch(
                    checked = isBlockingEnabled,
                    onCheckedChange = onToggleFiltering,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = StatusActive,
                        checkedBorderColor = Color.Transparent,
                        uncheckedThumbColor = TextSecondary,
                        uncheckedTrackColor = BgInput,
                        uncheckedBorderColor = BorderSubtle
                    )
                )
            }
        }
    }
}

@Composable
private fun StatsStrip(stats: LocalVpnService.DnsStats) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = BgSurface,
        border = BorderStroke(1.dp, BorderSubtle),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min)
                .padding(vertical = 14.dp)
        ) {
            StatCell(
                label = "BLOCKED",
                value = formatCount(stats.blocked),
                valueColor = if (stats.blocked > 0) StatusActive else TextPrimary,
                modifier = Modifier.weight(1f)
            )
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .fillMaxHeight()
                    .background(DividerHairline)
            )
            StatCell(
                label = "CACHED",
                value = formatCount(stats.cached),
                valueColor = TextPrimary,
                modifier = Modifier.weight(1f)
            )
            Box(
                modifier = Modifier
                    .width(1.dp)
                    .fillMaxHeight()
                    .background(DividerHairline)
            )
            StatCell(
                label = "UPSTREAM",
                value = formatCount(stats.forwarded),
                valueColor = TextPrimary,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun StatCell(
    label: String,
    value: String,
    valueColor: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier.padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = value,
            fontSize = 19.sp,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
            color = valueColor,
            maxLines = 1
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = label,
            fontSize = 10.sp,
            fontWeight = FontWeight.Medium,
            letterSpacing = 0.8.sp,
            color = TextMuted
        )
    }
}

@Composable
private fun AddDomainBar(
    value: String,
    errorMessage: String?,
    onValueChange: (String) -> Unit,
    onSubmit: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = BgInput,
                border = BorderStroke(
                    1.dp,
                    if (errorMessage != null) ErrorColor.copy(alpha = 0.7f) else BorderSubtle
                ),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(modifier = Modifier.weight(1f)) {
                        if (value.isEmpty()) {
                            Text(
                                text = "Add domain (e.g. ads.example.com)",
                                fontSize = 14.sp,
                                color = TextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        BasicTextField(
                            value = value,
                            onValueChange = onValueChange,
                            singleLine = true,
                            textStyle = TextStyle(
                                color = TextPrimary,
                                fontSize = 14.sp,
                                fontFamily = FontFamily.Monospace
                            ),
                            cursorBrush = SolidColor(TextPrimary),
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Uri,
                                capitalization = KeyboardCapitalization.None,
                                autoCorrect = false,
                                imeAction = ImeAction.Done
                            ),
                            keyboardActions = KeyboardActions(onDone = { onSubmit() }),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    if (value.isNotEmpty()) {
                        IconButton(
                            onClick = { onValueChange("") },
                            modifier = Modifier.size(24.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Clear,
                                contentDescription = "Clear",
                                tint = TextMuted,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
            }

            Button(
                onClick = onSubmit,
                enabled = value.isNotBlank(),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TextPrimary,
                    contentColor = BgCanvas,
                    disabledContainerColor = BgInput,
                    disabledContentColor = TextMuted
                ),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                contentPadding = PaddingValues(horizontal = 16.dp),
                modifier = Modifier.height(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.Add,
                    contentDescription = "Add domain",
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = "Add",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }

        if (errorMessage != null) {
            Text(
                text = errorMessage,
                fontSize = 12.sp,
                color = ErrorColor,
                modifier = Modifier.padding(start = 4.dp)
            )
        }
    }
}

@Composable
private fun SearchBarField(
    query: String,
    onQueryChange: (String) -> Unit
) {
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = BgSurface,
        border = BorderStroke(1.dp, BorderSubtle),
        modifier = Modifier
            .fillMaxWidth()
            .height(42.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = Icons.Default.Search,
                contentDescription = null,
                tint = TextMuted,
                modifier = Modifier.size(16.dp)
            )
            Box(modifier = Modifier.weight(1f)) {
                if (query.isEmpty()) {
                    Text(
                        text = "Filter domains",
                        fontSize = 13.sp,
                        color = TextMuted
                    )
                }
                BasicTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    textStyle = TextStyle(
                        color = TextPrimary,
                        fontSize = 13.sp
                    ),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri,
                        capitalization = KeyboardCapitalization.None,
                        autoCorrect = false,
                        imeAction = ImeAction.Search
                    ),
                    cursorBrush = SolidColor(TextPrimary),
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (query.isNotEmpty()) {
                IconButton(
                    onClick = { onQueryChange("") },
                    modifier = Modifier.size(22.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.Clear,
                        contentDescription = "Clear filter",
                        tint = TextMuted,
                        modifier = Modifier.size(15.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun BlocklistContainer(
    domains: List<String>,
    totalCount: Int,
    searchQuery: String,
    onRemove: (String) -> Unit
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = BgSurface,
        border = BorderStroke(1.dp, BorderSubtle),
        modifier = Modifier.fillMaxWidth()
    ) {
        if (domains.isEmpty()) {
            val message = if (totalCount == 0) {
                "No domains blocked yet. Add one above."
            } else {
                "No matches for \"$searchQuery\"."
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 28.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = message,
                    fontSize = 13.sp,
                    color = TextMuted
                )
            }
        } else {
            Column(modifier = Modifier.fillMaxWidth()) {
                domains.forEachIndexed { index, domain ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 16.dp, end = 8.dp, top = 6.dp, bottom = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = domain,
                            fontSize = 14.sp,
                            fontFamily = FontFamily.Monospace,
                            color = TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 8.dp)
                        )
                        IconButton(
                            onClick = { onRemove(domain) },
                            modifier = Modifier.size(36.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "Remove $domain",
                                tint = TextMuted,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                    if (index < domains.lastIndex) {
                        Divider(
                            color = DividerHairline,
                            thickness = 1.dp,
                            modifier = Modifier.padding(start = 16.dp)
                        )
                    }
                }
            }
        }
    }
}

private fun formatCount(value: Long): String {
    return when {
        value >= 1_000_000L -> String.format(Locale.US, "%.1fM", value / 1_000_000.0)
        value >= 10_000L -> String.format(Locale.US, "%.1fK", value / 1_000.0)
        else -> value.toString()
    }
}
