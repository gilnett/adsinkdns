package com.adsinkdns.app

import java.io.File
import java.io.IOException
import java.util.Properties

/**
 * Pure-JVM boot/auto-start persistence and decision helper.
 * Zero `android.*` imports so JVM unit tests exercise all boot & crash-recovery paths.
 */
object BootAutoStartHelper {
    const val BOOT_STATE_FILE = "boot_state.properties"
    const val LEGACY_VPN_ACTIVE_FLAG = "vpn_active.flag"

    const val ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED"
    const val ACTION_LOCKED_BOOT_COMPLETED = "android.intent.action.LOCKED_BOOT_COMPLETED"
    const val ACTION_QUICKBOOT_POWERON = "android.intent.action.QUICKBOOT_POWERON"
    const val ACTION_MY_PACKAGE_REPLACED = "android.intent.action.MY_PACKAGE_REPLACED"

    private const val KEY_LAUNCH_AT_STARTUP = "launch_at_startup"
    private const val KEY_DESIRED_SHIELD_ACTIVE = "desired_shield_active"
    private const val KEY_NOTIFICATIONS_ENABLED = "notifications_enabled"
    private const val KEY_DNS_PORT = "dns_port"
    private const val KEY_ALWAYS_ON_VPN = "always_on_vpn"
    private const val KEY_LAST_HANDLED_EXIT_TS = "last_handled_exit_ts"

    data class BootState(
        val launchAtStartup: Boolean = false,
        val desiredShieldActive: Boolean = false,
        val notificationsEnabled: Boolean = true,
        val dnsPort: Int = DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT,
        val alwaysOnVpnEnabled: Boolean = false,
        val lastHandledExitTimestamp: Long = 0L,
    )

    fun readState(filesDir: File): BootState {
        val file = File(filesDir, BOOT_STATE_FILE)
        val legacyFlag = File(filesDir, LEGACY_VPN_ACTIVE_FLAG).exists()
        if (!file.exists()) {
            return BootState(desiredShieldActive = legacyFlag)
        }
        val props = Properties()
        try {
            file.inputStream().use { props.load(it) }
        } catch (_: IOException) {
            return BootState(desiredShieldActive = legacyFlag)
        }
        val launch = props.getProperty(KEY_LAUNCH_AT_STARTUP)?.toBooleanStrictOrNull() ?: false
        val desired = props.getProperty(KEY_DESIRED_SHIELD_ACTIVE)?.toBooleanStrictOrNull()
            ?: legacyFlag
        val notif = props.getProperty(KEY_NOTIFICATIONS_ENABLED)?.toBooleanStrictOrNull() ?: true
        val parsedPort = props.getProperty(KEY_DNS_PORT)?.toIntOrNull()
            ?: DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
        val validPort = if (parsedPort in 1..65535) {
            parsedPort
        } else {
            DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
        }
        val alwaysOn = props.getProperty(KEY_ALWAYS_ON_VPN)?.toBooleanStrictOrNull() ?: false
        val lastExitTs = props.getProperty(KEY_LAST_HANDLED_EXIT_TS)?.toLongOrNull() ?: 0L
        return BootState(
            launchAtStartup = launch,
            desiredShieldActive = desired,
            notificationsEnabled = notif,
            dnsPort = validPort,
            alwaysOnVpnEnabled = alwaysOn,
            lastHandledExitTimestamp = lastExitTs,
        )
    }

    fun writeState(filesDir: File, state: BootState) {
        val props = Properties().apply {
            setProperty(KEY_LAUNCH_AT_STARTUP, state.launchAtStartup.toString())
            setProperty(KEY_DESIRED_SHIELD_ACTIVE, state.desiredShieldActive.toString())
            setProperty(KEY_NOTIFICATIONS_ENABLED, state.notificationsEnabled.toString())
            setProperty(KEY_DNS_PORT, state.dnsPort.toString())
            setProperty(KEY_ALWAYS_ON_VPN, state.alwaysOnVpnEnabled.toString())
            setProperty(KEY_LAST_HANDLED_EXIT_TS, state.lastHandledExitTimestamp.toString())
        }
        try {
            if (!filesDir.exists()) filesDir.mkdirs()
            val tmp = File(filesDir, "$BOOT_STATE_FILE.tmp")
            val dest = File(filesDir, BOOT_STATE_FILE)
            tmp.outputStream().use { props.store(it, "AdSinkDNS boot state") }
            if (!tmp.renameTo(dest)) {
                dest.outputStream().use { props.store(it, "AdSinkDNS boot state") }
                tmp.delete()
            }
        } catch (_: IOException) {
        }
    }

    private val stateLock = Any()

    fun updateState(filesDir: File, transform: (BootState) -> BootState): BootState =
        synchronized(stateLock) {
            val updated = transform(readState(filesDir))
            writeState(filesDir, updated)
            updated
        }

    fun shouldAutoStartVpn(
        action: String?,
        state: BootState,
        hasVpnConsent: Boolean,
    ): Boolean {
        if (!hasVpnConsent || !state.desiredShieldActive) {
            return false
        }
        return when (action) {
            ACTION_MY_PACKAGE_REPLACED -> true
            ACTION_BOOT_COMPLETED,
            ACTION_LOCKED_BOOT_COMPLETED,
            ACTION_QUICKBOOT_POWERON,
            -> state.launchAtStartup
            else -> false
        }
    }
}
