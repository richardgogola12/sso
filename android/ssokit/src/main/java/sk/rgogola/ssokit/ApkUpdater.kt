package sk.rgogola.ssokit

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.ProgressBar
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Updater APK z GitHub Releases (rovnaký princíp ako PHP AppUpdater).
 *
 *   ApkUpdater(this, "vlastnik/repo").checkOnStart(this)   // v onCreate hlavnej aktivity
 *
 * Release musí obsahovať .apk podpísané ROVNAKÝM kľúčom ako nainštalovaná appka
 * a tag vo formáte v1.2.3 (porovnáva sa s versionName).
 */
class ApkUpdater(
    context: Context,
    private val repo: String,
    private val githubToken: String? = null,
    private val apiBase: String = "https://api.github.com",
) {
    data class Update(
        val current: String,
        val latest: String,
        val notes: String,
        val apiUrl: String,
        val downloadUrl: String,
        val size: Long,
    )

    private val ctx = context.applicationContext

    val currentVersion: String
        get() = ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "0.0.0"

    /** Vráti dostupnú novšiu verziu, alebo null. */
    suspend fun check(): Update? = withContext(Dispatchers.IO) {
        val json = JSONObject(get("${apiBase.trimEnd('/')}/repos/$repo/releases/latest"))
        val latest = json.optString("tag_name").trimStart('v', 'V')
        val assets = json.optJSONArray("assets") ?: return@withContext null
        for (i in 0 until assets.length()) {
            val a = assets.getJSONObject(i)
            if (a.getString("name").endsWith(".apk", ignoreCase = true)) {
                return@withContext if (compare(latest, currentVersion) > 0) Update(
                    current = currentVersion,
                    latest = latest,
                    notes = json.optString("body"),
                    apiUrl = a.getString("url"),
                    downloadUrl = a.getString("browser_download_url"),
                    size = a.optLong("size"),
                ) else null
            }
        }
        null
    }

    /** Stiahne APK do cache. onProgress dostáva 0..100. */
    suspend fun download(update: Update, onProgress: (Int) -> Unit = {}): File = withContext(Dispatchers.IO) {
        val dir = File(ctx.cacheDir, "ssokit_updates").apply { mkdirs() }
        dir.listFiles()?.forEach { it.delete() }
        val out = File(dir, "update-${update.latest}.apk")
        val conn = open(if (githubToken.isNullOrEmpty()) update.downloadUrl else update.apiUrl, "application/octet-stream")
        try {
            if (conn.responseCode >= 400) throw IOException("Sťahovanie zlyhalo (HTTP ${conn.responseCode}).")
            val total = conn.contentLengthLong.takeIf { it > 0 } ?: update.size
            conn.inputStream.use { input ->
                out.outputStream().use { output ->
                    val buf = ByteArray(64 * 1024)
                    var done = 0L
                    var lastPct = -1
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        output.write(buf, 0, n)
                        done += n
                        if (total > 0) {
                            val pct = (done * 100 / total).toInt()
                            if (pct != lastPct) {
                                lastPct = pct
                                withContext(Dispatchers.Main) { onProgress(pct) }
                            }
                        }
                    }
                }
            }
        } finally {
            conn.disconnect()
        }
        out
    }

    /** Spustí inštaláciu. Ak appka nemá povolenie inštalovať, otvorí nastavenia a vráti false. */
    fun install(activity: Activity, apk: File): Boolean {
        if (!activity.packageManager.canRequestPackageInstalls()) {
            Toast.makeText(activity, "Povoľ inštaláciu aktualizácií a skús znova.", Toast.LENGTH_LONG).show()
            activity.startActivity(
                Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activity.packageName}"))
            )
            return false
        }
        val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.ssokit.files", apk)
        activity.startActivity(
            Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        )
        return true
    }

    /**
     * Pohodlná verzia: skontroluje GitHub a ak je nová verzia, ukáže dialóg
     * (Aktualizovať / Neskôr), stiahne s priebehom a spustí inštaláciu. Chyby ticho ignoruje.
     */
    fun <A> checkOnStart(activity: A) where A : Activity, A : LifecycleOwner {
        activity.lifecycleScope.launch {
            val upd = runCatching { check() }.getOrNull() ?: return@launch
            if (activity.isFinishing) return@launch
            AlertDialog.Builder(activity)
                .setTitle("Nová verzia ${upd.latest}")
                .setMessage(
                    "Máš verziu ${upd.current}." +
                        (if (upd.notes.isNotBlank()) "\n\n${upd.notes.take(1500)}" else "")
                )
                .setPositiveButton("Aktualizovať") { _, _ -> downloadWithDialog(activity, upd) }
                .setNegativeButton("Neskôr", null)
                .show()
        }
    }

    private fun <A> downloadWithDialog(activity: A, upd: Update) where A : Activity, A : LifecycleOwner {
        val bar = ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            setPadding(48, 32, 48, 0)
        }
        val dialog = AlertDialog.Builder(activity)
            .setTitle("Sťahujem ${upd.latest}…")
            .setView(bar)
            .setCancelable(false)
            .show()
        activity.lifecycleScope.launch {
            val result = runCatching { download(upd) { bar.progress = it } }
            dialog.dismiss()
            result.onSuccess { install(activity, it) }
                .onFailure { Toast.makeText(activity, it.message ?: "Sťahovanie zlyhalo", Toast.LENGTH_LONG).show() }
        }
    }

    private fun get(url: String): String {
        val conn = open(url, "application/vnd.github+json")
        try {
            val code = conn.responseCode
            if (code == 404) throw IOException("Release sa nenašiel (súkromné repo potrebuje token).")
            if (code >= 400) throw IOException("GitHub HTTP $code")
            return conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun open(url: String, accept: String): HttpURLConnection {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15_000
        conn.readTimeout = 60_000
        conn.instanceFollowRedirects = true
        conn.setRequestProperty("Accept", accept)
        conn.setRequestProperty("User-Agent", "ssokit-ApkUpdater")
        if (!githubToken.isNullOrEmpty()) conn.setRequestProperty("Authorization", "Bearer $githubToken")
        return conn
    }

    companion object {
        /** Porovná verzie 1.2.10 vs 1.2.9 (−1 / 0 / 1). */
        fun compare(a: String, b: String): Int {
            fun parts(v: String) = v.trimStart('v', 'V').takeWhile { it.isDigit() || it == '.' }
                .split('.').filter { it.isNotEmpty() }.map { it.toIntOrNull() ?: 0 }
            val pa = parts(a)
            val pb = parts(b)
            for (i in 0 until maxOf(pa.size, pb.size)) {
                val d = (pa.getOrElse(i) { 0 }).compareTo(pb.getOrElse(i) { 0 })
                if (d != 0) return d
            }
            return 0
        }
    }
}
