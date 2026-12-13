package sk.rgogola.ssokit

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Prijme návrat z prihlasovacej stránky (napr. cloudapp://sso?code=...),
 * vymení kód za tokeny a vráti používateľa do appky.
 * Deklaruje sa v manifeste appky s intent-filtrom pre jej schému (pozri návod).
 */
class SsoRedirectActivity : Activity() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri = intent?.data
        if (uri == null) {
            backToApp()
            return
        }
        scope.launch {
            Sso.handleRedirect(uri).onFailure {
                Toast.makeText(this@SsoRedirectActivity, it.message ?: "Prihlásenie zlyhalo", Toast.LENGTH_LONG).show()
            }
            backToApp()
        }
    }

    private fun backToApp() {
        packageManager.getLaunchIntentForPackage(packageName)?.let {
            it.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(it)
        }
        finish()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
