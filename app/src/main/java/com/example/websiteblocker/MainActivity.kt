package com.example.websiteblocker

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.view.WindowCompat

private val AppDarkColorScheme = darkColorScheme(
    background = androidx.compose.ui.graphics.Color(0xFF0E0F11),
    surface = androidx.compose.ui.graphics.Color(0xFF16181C),
    surfaceVariant = androidx.compose.ui.graphics.Color(0xFF1C1F25),
    onBackground = androidx.compose.ui.graphics.Color(0xFFF3F4F6),
    onSurface = androidx.compose.ui.graphics.Color(0xFFF3F4F6),
    onSurfaceVariant = androidx.compose.ui.graphics.Color(0xFF8B929E),
    primary = androidx.compose.ui.graphics.Color(0xFFF3F4F6),
    onPrimary = androidx.compose.ui.graphics.Color(0xFF0E0F11),
    outline = androidx.compose.ui.graphics.Color(0xFF24272D),
    error = androidx.compose.ui.graphics.Color(0xFFEF4444)
)

class MainActivity : ComponentActivity() {

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            requestNotificationPermissionIfNeeded()
            startVpnService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* Notification is optional for VPN operation */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        window.statusBarColor = Color.TRANSPARENT
        window.navigationBarColor = Color.TRANSPARENT
        val insetsController = WindowCompat.getInsetsController(window, window.decorView)
        insetsController.isAppearanceLightStatusBars = false
        insetsController.isAppearanceLightNavigationBars = false

        BlocklistManager.init(applicationContext)

        setContent {
            MaterialTheme(colorScheme = AppDarkColorScheme) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    MainScreen(
                        onToggleVpn = { shouldStart ->
                            if (shouldStart) {
                                prepareAndStartVpn()
                            } else {
                                stopVpnService()
                            }
                        }
                    )
                }
            }
        }
    }

    private fun prepareAndStartVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPrepareLauncher.launch(intent)
        } else {
            requestNotificationPermissionIfNeeded()
            startVpnService()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, LocalVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun stopVpnService() {
        val intent = Intent(this, LocalVpnService::class.java).apply {
            action = LocalVpnService.ACTION_STOP_VPN
        }
        startService(intent)
    }
}
