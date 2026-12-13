package sk.rgogola.ssokit

import android.app.Activity
import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.util.Base64
import androidx.browser.customtabs.CustomTabsIntent
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Spoločné prihlásenie (SSO) pre Android appky.
 *
 *   Sso.init(context, Sso.Config(
 *       authUrl = "https://example.sk/auth",
 *       clientId = "cloud",
 *       redirectUri = "cloudapp://sso",
 *   ))
 *   if (!Sso.isLoggedIn) Sso.login(activity)
 *   val token = Sso.accessToken()            // do hlavičky Authorization: Bearer ...
 *   Sso.user.collect { ... }                  // zmena prihlásenia
 */
object Sso {

    data class Config(
        val authUrl: String,
        val clientId: String,
        val redirectUri: String,
        val deviceName: String = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
    )

    data class User(
        val id: Int,
        val username: String,
        val name: String,
        val email: String?,
        val role: String,
    ) {
        val isAdmin get() = role == "admin"
    }

    class SsoException(message: String, val loggedOut: Boolean = false) : IOException(message)

    private lateinit var config: Config
    private lateinit var prefs: SharedPreferences
    private val refreshLock = Mutex()
    private val _user = MutableStateFlow<User?>(null)
    private val _lastError = MutableStateFlow<String?>(null)

    /** Aktuálne prihlásený používateľ (null = odhlásený). */
    val user: StateFlow<User?> = _user.asStateFlow()

    /** Posledná chyba prihlásenia (na zobrazenie používateľovi). */
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    val isLoggedIn: Boolean get() = prefs.getString(K_REFRESH, null) != null

    fun init(context: Context, config: Config) {
        this.config = config.copy(authUrl = config.authUrl.trimEnd('/'))
        prefs = openPrefs(context.applicationContext)
        _user.value = loadUser()
    }

    // ------------------------------------------------------------------
    //  Prihlásenie
    // ------------------------------------------------------------------

    /** Otvorí prihlasovaciu stránku (Custom Tab). Výsledok príde cez [SsoRedirectActivity]. */
    fun login(activity: Activity) {
        val verifier = randomString(48)
        val state = randomString(24)
        prefs.edit().putString(K_VERIFIER, verifier).putString(K_STATE, state).apply()
        val challenge = b64u(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))
        val uri = Uri.parse("${config.authUrl}/authorize.php").buildUpon()
            .appendQueryParameter("client_id", config.clientId)
            .appendQueryParameter("redirect_uri", config.redirectUri)
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("state", state)
            .appendQueryParameter("code_challenge", challenge)
            .appendQueryParameter("code_challenge_method", "S256")
            .appendQueryParameter("device", config.deviceName)
            .build()
        _lastError.value = null
        CustomTabsIntent.Builder().setShowTitle(true).build().launchUrl(activity, uri)
    }

    /** Volá [SsoRedirectActivity] po návrate z prehliadača. */
    internal suspend fun handleRedirect(uri: Uri): Result<User> = runCatching {
        val expectedState = prefs.getString(K_STATE, null)
        val verifier = prefs.getString(K_VERIFIER, null)
        prefs.edit().remove(K_STATE).remove(K_VERIFIER).apply()

        uri.getQueryParameter("error")?.let { throw SsoException("Prihlásenie zlyhalo: $it") }
        val code = uri.getQueryParameter("code") ?: throw SsoException("Chýba kód prihlásenia.")
        if (expectedState == null || verifier == null || uri.getQueryParameter("state") != expectedState) {
            throw SsoException("Neplatný stav prihlásenia, skús to znova.")
        }
        val json = post(
            "token.php", mapOf(
                "grant_type" to "authorization_code",
                "client_id" to config.clientId,
                "code" to code,
                "code_verifier" to verifier,
                "redirect_uri" to config.redirectUri,
            )
        )
        saveTokens(json)
    }.onFailure { _lastError.value = it.message }

    // ------------------------------------------------------------------
    //  Tokeny
    // ------------------------------------------------------------------

    /**
     * Platný access token (podľa potreby ho obnoví). Null = používateľ nie je prihlásený.
     * Pri sieťovej chybe vyhodí IOException (používateľ zostane prihlásený).
     */
    suspend fun accessToken(): String? = refreshLock.withLock {
        val refresh = prefs.getString(K_REFRESH, null) ?: return null
        val access = prefs.getString(K_ACCESS, null)
        val exp = prefs.getLong(K_ACCESS_EXP, 0)
        if (access != null && System.currentTimeMillis() < exp - 60_000) {
            return access
        }
        try {
            val json = post(
                "token.php", mapOf(
                    "grant_type" to "refresh_token",
                    "client_id" to config.clientId,
                    "refresh_token" to refresh,
                )
            )
            saveTokens(json)
            prefs.getString(K_ACCESS, null)
        } catch (e: SsoException) {
            if (e.loggedOut) {
                clear()
                null
            } else throw e
        }
    }

    /** Hodnota pre hlavičku Authorization, alebo null. */
    suspend fun authorizationHeader(): String? = accessToken()?.let { "Bearer $it" }

    /** Odhlási toto zariadenie (zruší token na serveri). */
    suspend fun logout() {
        val refresh = prefs.getString(K_REFRESH, null)
        clear()
        if (refresh != null) {
            runCatching {
                post("token.php", mapOf("grant_type" to "revoke", "client_id" to config.clientId, "refresh_token" to refresh))
            }
        }
    }

    // ------------------------------------------------------------------
    //  Interné
    // ------------------------------------------------------------------

    private fun saveTokens(json: JSONObject): User {
        val u = json.getJSONObject("user")
        val user = User(
            id = u.getInt("id"),
            username = u.getString("username"),
            name = u.optString("name", u.getString("username")),
            email = u.optString("email").takeIf { it.isNotEmpty() && it != "null" },
            role = u.optString("role", "user"),
        )
        prefs.edit()
            .putString(K_ACCESS, json.getString("access_token"))
            .putLong(K_ACCESS_EXP, System.currentTimeMillis() + json.getLong("expires_in") * 1000)
            .putString(K_REFRESH, json.getString("refresh_token"))
            .putString(K_USER, u.toString())
            .apply()
        _user.value = user
        return user
    }

    private fun loadUser(): User? {
        if (prefs.getString(K_REFRESH, null) == null) return null
        return runCatching {
            val u = JSONObject(prefs.getString(K_USER, null)!!)
            User(
                u.getInt("id"), u.getString("username"), u.optString("name"),
                u.optString("email").takeIf { it.isNotEmpty() && it != "null" }, u.optString("role", "user"),
            )
        }.getOrNull()
    }

    private fun clear() {
        prefs.edit().remove(K_ACCESS).remove(K_ACCESS_EXP).remove(K_REFRESH).remove(K_USER).apply()
        _user.value = null
    }

    private suspend fun post(endpoint: String, params: Map<String, String>): JSONObject = withContext(Dispatchers.IO) {
        val conn = URL("${config.authUrl}/api/$endpoint").openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 15_000
            conn.readTimeout = 20_000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            conn.setRequestProperty("Accept", "application/json")
            val body = params.entries.joinToString("&") {
                URLEncoder.encode(it.key, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8")
            }
            conn.outputStream.use { it.write(body.toByteArray()) }
            val code = conn.responseCode
            val text = (if (code < 400) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrElse {
                throw SsoException("Neplatná odpoveď servera (HTTP $code).")
            }
            if (code >= 400) {
                val desc = json.optString("error_description").ifEmpty { json.optString("error", "HTTP $code") }
                // invalid_grant / access_denied = prihlásenie už neplatí
                val loggedOut = json.optString("error") in setOf("invalid_grant", "access_denied", "invalid_client")
                throw SsoException(desc, loggedOut)
            }
            json
        } finally {
            conn.disconnect()
        }
    }

    private fun openPrefs(ctx: Context): SharedPreferences = try {
        val key = MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        EncryptedSharedPreferences.create(
            ctx, "ssokit_secure", key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (e: Exception) {
        // Poškodený keystore (napr. po obnove zálohy) – začneme odznova.
        ctx.deleteSharedPreferences("ssokit_secure")
        val key = MasterKey.Builder(ctx).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        EncryptedSharedPreferences.create(
            ctx, "ssokit_secure", key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    private fun randomString(bytes: Int): String = ByteArray(bytes).also { SecureRandom().nextBytes(it) }.let(::b64u)

    private fun b64u(b: ByteArray): String =
        Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private const val K_ACCESS = "access"
    private const val K_ACCESS_EXP = "access_exp"
    private const val K_REFRESH = "refresh"
    private const val K_USER = "user"
    private const val K_STATE = "pkce_state"
    private const val K_VERIFIER = "pkce_verifier"
}
