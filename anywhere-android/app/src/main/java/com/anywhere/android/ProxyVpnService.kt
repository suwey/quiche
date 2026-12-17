package com.anywhere.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import org.json.JSONObject
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat

/**
 * VPN service that hosts the Rust anywhere engine.
 *
 * This service:
 *   1. Establishes a VPN interface via VpnService.Builder
 *   2. Passes the TUN fd to the Rust engine via JNI
 *   3. Provides socket protection via VpnService.protect()
 *   4. Runs as a foreground service to stay alive
 */
class ProxyVpnService : VpnService() {

    companion object {
        private const val TAG = "ProxyVpnService"
        private const val NOTIFICATION_ID = 1
        private const val CHANNEL_ID = "anywhere_service"
        private const val VPN_MTU = 1500
        private const val VPN_ADDRESS = "10.0.0.1"
        private const val VPN_ROUTE = "0.0.0.0"
        private const val VPN_ROUTE_PREFIX = 0
        private const val VPN_DNS = "10.0.0.2"

        const val ACTION_START = "com.anywhere.android.START"
        const val ACTION_STOP = "com.anywhere.android.STOP"
        private const val PREFS_NAME = "anywhere_state"
        private const val KEY_SHOULD_RUN = "should_run"

        /**
         * Wall clock of the most recent `startEngine` call, i.e. of the run
         * whose `started_at` the engine writes into engine_status.json. The
         * file outlives a restart, so without this the Activity can display
         * the previous run's network probe (observed: a stale `10.0.0.1`
         * staying on screen after a build that reports a different address).
         */
        @Volatile
        var engineLaunchedAt = 0L
    }

    private var tunFd: ParcelFileDescriptor? = null
    private var engineRunning = false

    /**
     * VpnService.protect(int) is inherited from the parent class.
     * The Rust JNI layer calls it directly on this object via reflection.
     */

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.i(TAG, "onStartCommand (intent=${intent?.action ?: "null (system restart)"})")

        when (intent?.action) {
            ACTION_START -> {
                setShouldRun(true)
                startVpn()
            }
            ACTION_STOP -> {
                setShouldRun(false)
                // Drop any pending web-UI restart request first: the JNI task
                // consumes the flag whenever the engine exits, and without
                // this an earlier save would auto-restart the VPN right
                // after this explicit stop.
                try {
                    EngineBridge.clearRestartFlag()
                } catch (e: Throwable) {
                    Log.w(TAG, "clearRestartFlag failed (engine not loaded?)", e)
                }
                stopVpn()
                stopSelf()
            }
            null -> {
                // System restart (START_STICKY) — check if we should auto-resume
                if (getShouldRun()) {
                    Log.i(TAG, "Auto-resuming VPN after system restart")
                    startVpn()
                } else {
                    Log.i(TAG, "System restart but VPN was not running, stopping")
                    stopSelf()
                }
            }
        }

        return START_STICKY
    }

    private fun startVpn() {
        createNotificationChannel()
        val notification = createNotification("Starting...")
        startForeground(NOTIFICATION_ID, notification)

        val builder = Builder()
            .setSession("Anywhere")
            .setMtu(1500)
            .addAddress(VPN_ADDRESS, 24)
            .addRoute(VPN_ROUTE, VPN_ROUTE_PREFIX)
            .addDnsServer(VPN_DNS)
            .setConfigureIntent(
                PendingIntent.getActivity(
                    this, 0,
                    Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE
                )
            )

        // Ensure config file exists — copy bundled default if missing
        copyDefaultConfig()
        val config = getConfig()

        // IPv6 plane: when the config sets tun addr6 (e.g.
        // "fdfe:dcba:9876::1/64"), add the v6 address and a ::/0 route so
        // fake-ip AAAA answers are actually reachable through the tunnel.
        // Unset → v4-only VPN, plus the v4-only leak guard (see
        // applyVpnV6Address): v6 is captured into the TUN where the engine
        // rejects it, instead of bypassing the VPN via the physical network.
        applyVpnV6Address(builder, config)

        // Pre-download geo rule-set files BEFORE establishing the VPN tunnel.
        // Once the TUN interface is up, all unprotected sockets get routed
        // into the TUN — but the rules engine (which decides routing) hasn't
        // started yet, creating a deadlock.  By downloading now (while the
        // physical network is still directly accessible) we break the cycle.
        //
        // NOTE: Must run on a background thread — Android forbids network
        // operations on the main thread (NetworkOnMainThreadException).
        val prefetchLatch = java.util.concurrent.CountDownLatch(1)
        Thread {
            try {
                prefetchGeoRules(config)
            } finally {
                prefetchLatch.countDown()
            }
        }.start()
        prefetchLatch.await(60, java.util.concurrent.TimeUnit.SECONDS)

        // Apply per-app VPN filtering (include_package/exclude_package) to
        // the builder BEFORE establishing the tunnel. Failures (unknown
        // package, both lists set) must not crash the service — surface them
        // through engine_status.json like every other pre-engine error.
        try {
            applyPackageFilter(builder, config)
        } catch (e: Exception) {
            Log.e(TAG, "Per-app package filter failed", e)
            writeEngineStatus(
                running = false,
                errors = listOf("分应用配置错误: ${e.message}")
            )
            stopSelf()
            return
        }

        // Establish the VPN tunnel AFTER geo rules are cached.
        tunFd = builder.establish()
        if (tunFd == null) {
            Log.e(TAG, "VpnService.establish() returned null — permission denied?")
            writeEngineStatus(running = false, errors = listOf("VPN permission denied or establish failed"))
            stopSelf()
            return
        }

        val fd = tunFd!!.fd
        val cacheDir = filesDir.absolutePath
        // Ensure cache dir exists for geo rule-set downloads
        java.io.File(cacheDir, "rule_set").mkdirs()
        // Copy bundled UI assets to filesDir/ui (for ServeDir)
        copyUiAssets()
        // Covers every start path (first start and web-UI restart alike).
        engineLaunchedAt = System.currentTimeMillis()
        val ret = EngineBridge.startEngine(config, fd, cacheDir, this)

        if (ret == 0) {
            engineRunning = true
            Log.i(TAG, "Engine started successfully")
            // Clear any stale errors from a previous failed attempt —
            // the engine is now running and will take over the JSON file.
            writeEngineStatus(running = true, errors = emptyList())
            updateUiNotification()
        } else {
            Log.e(TAG, "Engine failed to start (error $ret)")
            writeEngineStatus(running = false, errors = listOf("Engine failed to start (error $ret)"))
            stopVpn()
            stopSelf()
        }
    }

    private fun stopVpn() {
        if (engineRunning) {
            EngineBridge.stopEngine()
            engineRunning = false
        }

        tunFd?.close()
        tunFd = null

        stopForeground(STOP_FOREGROUND_REMOVE)
        Log.i(TAG, "Engine stopped")
    }

    /**
     * Called from JNI (via a background thread) when the Rust engine requests
     * a restart (e.g. after config edit via Web UI). Posts the actual
     * stop+start to the main thread to avoid concurrency issues.
     */
    fun onEngineRestart() {
        Handler(Looper.getMainLooper()).post {
            Log.i(TAG, "Engine requested restart, restarting VPN in-process")
            stopVpn()
            startVpn()
        }
    }

    private fun setShouldRun(value: Boolean) {
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_SHOULD_RUN, value)
            .apply()
    }

    private fun getShouldRun(): Boolean {
        return getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
            .getBoolean(KEY_SHOULD_RUN, false)
    }

    /**
     * Write a minimal engine_status.json for Kotlin-side errors that occur
     * before the Rust engine is running (e.g. establish() failure).
     * Once the engine starts, Rust overwrites this file with full status.
     */
    private fun writeEngineStatus(running: Boolean, errors: List<String> = emptyList()) {
        try {
            val noticeArr = org.json.JSONArray()
            errors.forEach { msg ->
                noticeArr.put(org.json.JSONObject().apply {
                    put("level", "error")
                    put("msg", msg)
                })
            }
            val json = org.json.JSONObject().apply {
                put("running", running)
                put("phase", if (running) "ready" else "stopped")
                put("started_at", JSONObject.NULL)
                put("notices", noticeArr)
                put("selected_node", JSONObject.NULL)
                put("mode", "rule")
            }
            java.io.File(filesDir, "engine_status.json").writeText(json.toString(2))
        } catch (e: Exception) {
            Log.e(TAG, "Failed to write engine_status.json: ${e.message}")
        }
    }

    private fun getConfig(): String {
        val configFile = java.io.File(filesDir, "anywhere.toml")
        return if (configFile.exists()) {
            val content = stripTomlComments(configFile.readText())
            // Parse UI port from config for notification display
            val listenRegex = Regex("""listen\s*=\s*["']?[\d.]+:(\d+)"""")
            uiPort = listenRegex.find(content)?.groupValues?.get(1)?.toIntOrNull() ?: 9090
            content
        } else {
            Log.w(TAG, "No config file found at ${configFile.absolutePath}, using minimal default")
            generateDefaultConfig()
        }
    }

    /**
     * Find an available TCP port starting from [start], trying up to [maxTries] ports.
     * Returns the available port number, or [start] if none found (fallback).
     */
    private fun findAvailablePort(start: Int = 9090, maxTries: Int = 20): Int {
        for (port in start until start + maxTries) {
            try {
                java.net.ServerSocket(port).use { it.reuseAddress = true }
                Log.i(TAG, "Found available UI port: $port")
                return port
            } catch (_: Exception) {
                Log.d(TAG, "Port $port in use, trying next...")
            }
        }
        Log.w(TAG, "No available port in range $start..${start + maxTries - 1}, using $start")
        return start
    }

    /**
     * Generate the default config with Android-appropriate paths.
     *
     * All paths are derived from the app's filesDir:
     *   - Config file:   filesDir/anywhere.toml
     *   - Cache dir:     filesDir/          (for geo rule-set downloads)
     *   - UI serve_path: filesDir/ui        (for static web assets, if any)
     *
     * The UI listen port is dynamically chosen to avoid conflicts.
     * The selected port is stored in [uiPort] for notification display.
     */
    private var uiPort: Int = 9090

    private fun generateDefaultConfig(): String {
        val baseDir = filesDir.absolutePath
        uiPort = findAvailablePort()
        return """
        [dns]
        remote = "1.1.1.1"
        direct = "223.5.5.5"

        [ui]
        listen = "0.0.0.0:$uiPort"
        secret = "admin"
        serve_path = "$baseDir/ui"

        [common]
        cache_dir = "$baseDir"

        [[inbounds]]
        type = "tun"
        addr = "10.0.0.1/24"
        mtu = 1500

        [[outbounds]]
        type = "direct"
        tag = "direct"

        [[rules]]
        type = "default"
        outbound = "direct"
        """.trimIndent()
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Anywhere",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Proxy service"
            setShowBadge(false)
        }
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(channel)
    }

    /**
     * Get the device's primary local IP address (non-loopback, non-VPN).
     * Falls back to the VPN interface address if no other IP is found.
     */
    private fun getLocalIpAddress(): String {
        try {
            val interfaces = java.net.NetworkInterface.getNetworkInterfaces()
            var bestIp: String? = null
            for (intf in interfaces) {
                // Skip VPN interface and loopback
                if (intf.isUp && !intf.isLoopback) {
                    val name = intf.name.lowercase()
                    // Skip tun/wlan0 is fine but prefer wlan/eth over tun
                    val isVpn = name.contains("tun") || name.contains("ppp")
                    for (addr in intf.inetAddresses) {
                        if (!addr.isLoopbackAddress && addr is java.net.Inet4Address) {
                            val ip = addr.hostAddress ?: continue
                            if (!isVpn) {
                                // Prefer non-VPN interfaces (wifi/eth)
                                return ip
                            }
                            if (bestIp == null) {
                                bestIp = ip
                            }
                        }
                    }
                }
            }
            if (bestIp != null) return bestIp
        } catch (e: Exception) {
            Log.w(TAG, "Failed to get local IP: ${e.message}")
        }
        return VPN_ADDRESS  // fallback to 10.0.0.1
    }

    /**
     * Global-unicast IPv6 on a non-VPN interface, or null when the network
     * has none. Link-local and ULA are skipped because a peer cannot route to
     * either — the same rule the engine's candidate gathering applies
     * (`p2p::candidate::classify_v6`).
     */
    private fun getLocalIpv6(): String? {
        return try {
            for (intf in java.net.NetworkInterface.getNetworkInterfaces()) {
                if (!intf.isUp || intf.isLoopback) continue
                val name = intf.name.lowercase()
                if (name.contains("tun") || name.contains("ppp")) continue
                for (addr in intf.inetAddresses) {
                    if (addr !is java.net.Inet6Address || addr.isLoopbackAddress
                        || addr.isLinkLocalAddress) continue
                    val first = addr.address[0].toInt() and 0xff
                    if (first and 0xfe == 0xfc) continue  // fc00::/7 ULA
                    return addr.hostAddress?.substringBefore('%')
                }
            }
            null
        } catch (e: Exception) {
            Log.w(TAG, "Failed to get local IPv6: ${e.message}")
            null
        }
    }

    private fun createNotification(text: String): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Anywhere")
            .setContentText(text)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    /**
     * Build a notification that shows process status + UI URL.
     * Tapping opens the management UI in browser.
     */
    private fun createUiNotification(): Notification {
        val ip = getLocalIpAddress()
        val url = "http://$ip:$uiPort"
        // Both families, not just the v4 the URL uses: the global v6 is the
        // address a peer reaches this device by when the network has a prefix.
        Log.i(TAG, "UI URL: $url  IPv6: ${getLocalIpv6() ?: "none"}")

        val openIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        val pendingIntent = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_IMMUTABLE
        )

        val status = if (engineRunning) "🟢 Running" else "🔴 Stopped"

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Anywhere  ·  $status")
            .setContentText(url)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, createNotification(text))
    }

    private fun updateUiNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIFICATION_ID, createUiNotification())
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN revoked by user")
        stopVpn()
        stopSelf()
    }

    /**
     * Pre-download geo rule-set (.srs) files referenced in the config before
     * the VPN tunnel is established.
     *
     * This breaks the startup deadlock: once the TUN interface is up, all
     * unprotected sockets are routed into the TUN, but the rules engine
     * (which governs TUN routing) hasn't started yet.  By fetching the files
     * now — while the physical network is still directly reachable – the
     * Rust engine can load them from cache on startup.
     *
     * Files that already exist in the cache directory are skipped.
     */
    private fun prefetchGeoRules(config: String) {
        val ruleSetDir = java.io.File(filesDir, "rule_set")
        if (!ruleSetDir.exists()) ruleSetDir.mkdirs()

        // Extract geo_url values from the TOML config.
        val urlRegex = Regex("""geo_url\s*=\s*["']([^"']+)["']""")
        val urls = urlRegex.findAll(config).map { it.groupValues[1] }.toList()

        if (urls.isEmpty()) return

        for (url in urls) {
            // Derive the cache filename the same way the Rust engine does:
            // sanitize every non-alphanumeric char to '_', append ".srs".
            val filename = url.toCharArray().joinToString("") { c ->
                if (c.isLetterOrDigit() || c == '-' || c == '_' || c == '.') c.toString() else "_"
            } + ".srs"
            val cacheFile = java.io.File(ruleSetDir, filename)
            if (cacheFile.exists()) {
                Log.i(TAG, "Geo rule cache hit: $filename")
                continue
            }

            try {
                Log.i(TAG, "Pre-downloading geo rule: $url")
                val connection = java.net.URL(url).openConnection() as java.net.HttpURLConnection
                connection.connectTimeout = 15_000
                connection.readTimeout = 30_000
                connection.requestMethod = "GET"
                connection.connect()

                if (connection.responseCode == 200) {
                    connection.inputStream.use { input ->
                        cacheFile.outputStream().use { output -> input.copyTo(output) }
                    }
                    Log.i(TAG, "Cached geo rule: $filename (${cacheFile.length()} bytes)")
                } else {
                    Log.w(TAG, "Failed to fetch $url: HTTP ${connection.responseCode}")
                }
                connection.disconnect()
            } catch (e: Exception) {
                Log.e(TAG, "Failed to pre-download geo rule $url", e)
            }
        }
    }

    /**
     * Extract a string-array TOML field from the config text, e.g.
     * `include_package = ["com.a", "com.b"]` (single- or multi-line arrays,
     * quoted items). Returns an empty list when the field is absent.
     *
     * Same lightweight-regex approach as [prefetchGeoRules] for `geo_url` —
     * the Kotlin side never parses the full TOML, it only pre-reads the few
     * fields that must be known BEFORE `establish()`.
     */
    private fun tomlStringArray(config: String, key: String): List<String> {
        val arrayRegex = Regex("""(?s)\b$key\s*=\s*\[([^\]]*)\]""")
        val inner = arrayRegex.find(config)?.groupValues?.get(1) ?: return emptyList()
        val itemRegex = Regex("""["']([^"']+)["']""")
        return itemRegex.findAll(inner).map { it.groupValues[1] }.toList()
    }

    /**
     * Apply the IPv6 plane from the TOML config's tun fields to the VPN
     * builder, BEFORE establish().
     *
     *  - `addr6` set (CIDR, e.g. `addr6 = "fdfe:dcba:9876::1/64"`) →
     *    dual-stack: add the v6 address and a ::/0 route so fake-ip AAAA
     *    answers are actually reachable through the tunnel.
     *  - `addr6` unset → v4-only VPN. A v4-only VPN does NOT stop the
     *    underlying network's v6: apps keep their physical-network global
     *    v6 addresses and would talk v6 around the tunnel entirely (the
     *    leak the other platforms' leak guards close). The leak guard
     *    (always on) therefore routes the whole v6 space into the TUN
     *    as well: the Rust engine's handler hijacks v6 DNS (dst_port 53)
     *    and rejects every other v6 packet with ICMPv6 no-route, so Happy
     *    Eyeballs clients fall back to v4 immediately.
     *
     * Same lightweight-regex approach as [tomlStringArray] — the Kotlin side
     * only pre-reads the few fields that must be known before establish()
     * (the Rust engine re-reads the full TOML itself).
     *
     * `addRoute("::", 0)` captures the whole v6 space including the ULA
     * fake-ip pool (fdfe::/8), so apps connecting to a fake AAAA answer
     * reach the TUN handler and the domain is restored there. Link-local
     * (fe80::) is managed by the kernel and not affected by VpnService
     * routes.
     */
    private fun applyVpnV6Address(builder: Builder, config: String) {
        val addr6Regex = Regex("""(?m)\baddr6\s*=\s*["']([^"']+)["']""")
        val cidr = addr6Regex.find(config)?.groupValues?.get(1)?.trim()
        if (cidr.isNullOrEmpty()) {
            // v4-only + leak guard (always on): capture v6 into the TUN,
            // where the engine's handler hijacks v6 DNS and rejects the
            // rest with ICMPv6 no-route (no v6 data plane to relay through).
            try {
                builder.addRoute("::", 0)
                Log.i(
                    TAG,
                    "VPN v4-only: v6 captured into TUN (no v6 data plane)"
                )
            } catch (e: Exception) {
                Log.e(TAG, "Failed to add v6 leak-guard route ::/0", e)
            }
            return
        }

        val parts = cidr.split("/")
        val addr = parts.getOrNull(0)?.trim().orEmpty()
        val prefix = parts.getOrNull(1)?.trim()?.toIntOrNull()
        if (addr.isEmpty() || prefix == null || prefix !in 0..128) {
            Log.w(TAG, "Invalid tun addr6 '$cidr' — IPv6 data plane disabled")
            return
        }

        try {
            builder.addAddress(addr, prefix)
            builder.addRoute("::", 0)
            Log.i(TAG, "VPN IPv6 enabled: $addr/$prefix (route ::/0)")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to add VPN IPv6 address $addr/$prefix", e)
        }
    }

    /**
     * Apply the Android per-app VPN filter ([inbounds.tun]
     * include_package / exclude_package) to the VPN builder, BEFORE
     * establish():
     *
     *  - include_package → addAllowedApplication: ONLY these apps' traffic
     *    enters the TUN; every other app keeps using the physical network.
     *  - exclude_package → addDisallowedApplication: these apps' traffic
     *    bypasses the VPN entirely and never reaches the Rust engine.
     *
     * The two lists are mutually exclusive (VpnService enforces the same
     * rule). Unknown package names make the Builder throw with the package
     * name in the message — the caller surfaces that to engine_status.json.
     */
    private fun applyPackageFilter(builder: Builder, config: String) {
        val include = tomlStringArray(config, "include_package")
        val exclude = tomlStringArray(config, "exclude_package")
        if (include.isNotEmpty() && exclude.isNotEmpty()) {
            throw IllegalStateException(
                "include_package 与 exclude_package 不能同时设置（Android VpnService 限制）"
            )
        }
        for (pkg in include) {
            Log.i(TAG, "VPN include package: $pkg")
            builder.addAllowedApplication(pkg)
        }
        for (pkg in exclude) {
            Log.i(TAG, "VPN exclude package: $pkg")
            builder.addDisallowedApplication(pkg)
        }
    }

    /**
     * Copy the bundled default config (assets/config/anywhere.toml) to
     * filesDir/anywhere.toml. Skipped if the user already has a config file
     * (e.g. from a previous run or manually edited via the Web UI).
     */
    private fun copyDefaultConfig() {
        val configFile = java.io.File(filesDir, "anywhere.toml")
        if (configFile.exists()) {
            Log.i(TAG, "Config file already exists at ${configFile.absolutePath}, skipping bundled copy")
            return
        }
        try {
            assets.open("config/anywhere.toml").use { input ->
                configFile.outputStream().use { output -> input.copyTo(output) }
            }
            Log.i(TAG, "Bundled config copied to ${configFile.absolutePath}")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to copy bundled config: ${e.message}")
        }
    }

    /**
     * Replace filesDir/ui with a fresh copy of bundled UI assets (metacubexd).
     *
     * Nuxt build output uses content-hashed filenames (e.g. _nuxt/abc123.js),
     * so a simple overwrite leaves stale files from previous builds.  We wipe
     * the entire ui directory first, then copy everything from assets/ui/.
     */
    private fun copyUiAssets() {
        val uiDir = java.io.File(filesDir, "ui")

        // Wipe the existing directory to remove stale hashed files
        if (uiDir.exists()) {
            uiDir.deleteRecursively()
        }
        uiDir.mkdirs()
        var copied = 0

        // Map asset dir names to output dir names (handle AAPT excluding '_' prefix)
        val dirRename = mapOf("nuxt" to "_nuxt")

        fun copyTree(assetPrefix: String, outDir: java.io.File) {
            val children = assets.list(assetPrefix) ?: return
            for (name in children) {
                val assetPath = "$assetPrefix/$name"
                val subChildren = assets.list(assetPath) ?: emptyArray()
                if (subChildren.isEmpty()) {
                    val outFile = java.io.File(outDir, name)
                    try {
                        outFile.parentFile?.mkdirs()
                        assets.open(assetPath).use { input ->
                            outFile.outputStream().use { output -> input.copyTo(output) }
                        }
                        copied++
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed to copy: $assetPath — ${e.message}")
                    }
                } else {
                    val outName = dirRename[name] ?: name
                    val subDir = java.io.File(outDir, outName)
                    if (!subDir.exists()) subDir.mkdirs()
                    copyTree(assetPath, subDir)
                }
            }
        }

        try {
            copyTree("ui", uiDir)
            Log.i(TAG, "UI assets replaced: $copied files to ${uiDir.absolutePath}")
        } catch (e: Exception) {
            Log.e(TAG, "copyUiAssets failed: ${e.message}")
        }
    }
}

/**
 * Strip TOML comments (`#` to end of line, outside quoted strings).
 *
 * The Kotlin side parses config values with lightweight regexes
 * ([tomlStringArray], the addr6/geo_url/listen matchers) which cannot
 * understand comments themselves — the bundled default config ships
 * commented-out examples (`# include_package = [...]`,
 * `# addr6 = "fdfe:..."`), and those examples used to poison the matchers:
 * the paired include/exclude comment examples tripped the mutual-exclusion
 * check and aborted startup, and the commented addr6 silently enabled the
 * v6 data plane. Run every regex parse over this function's output.
 *
 * Quote-aware: `#` inside `"..."`, `'...'` (incl. triple-quoted) or after a
 * backslash escape is preserved. Unterminated strings consume the rest of
 * the input (malformed TOML anyway).
 */
internal fun stripTomlComments(config: String): String {
    val out = StringBuilder(config.length)
    var i = 0
    val n = config.length
    while (i < n) {
        val c = config[i]
        when {
            c == '"' || c == '\'' -> {
                val triple = i + 2 < n && config[i + 1] == c && config[i + 2] == c
                val runLen = if (triple) 3 else 1
                out.append(config, i, i + runLen)
                i += runLen
                while (i < n) {
                    if (c == '"' && config[i] == '\\' && i + 1 < n) {
                        out.append(config, i, i + 2)
                        i += 2
                        continue
                    }
                    if (config[i] == c) {
                        if (!triple) {
                            out.append(c)
                            i++
                            break
                        }
                        if (i + 2 < n && config[i + 1] == c && config[i + 2] == c) {
                            out.append(config, i, i + 3)
                            i += 3
                            break
                        }
                    }
                    out.append(config[i])
                    i++
                }
            }
            c == '#' -> {
                while (i < n && config[i] != '\n') i++
            }
            else -> {
                out.append(c)
                i++
            }
        }
    }
    return out.toString()
}
