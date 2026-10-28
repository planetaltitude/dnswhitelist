package dev.dnswhitelist.app.security

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executor

/**
 * The Gatekeeper: every whitelist change = one fresh BiometricPrompt with
 * a CryptoObject wrapping the Keystore signing key (FLOWS F2 — per change,
 * no session windows). Biometric OR device credential (PIN/pattern) via
 * BIOMETRIC_STRONG | DEVICE_CREDENTIAL.
 *
 * The onSuccess callback receives the AuthenticationResult whose
 * crypto session authorizes SigningKey.sign(); the Keystore rejects the
 * private key use otherwise — the gate is hardware-enforced, our code
 * merely wires the prompt.
 */
object Gatekeeper {

    /** Can this device authenticate at all (hardware + enrolled credential)? */
    fun canAuthenticate(activity: FragmentActivity): Boolean {
        val bm = BiometricManager.from(activity)
        return bm.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
                or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        ) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Prompt once; on success run [action] (which should call
     * SigningKey.sign — the crypto session is bound to this prompt).
     * [onError] receives the human-readable failure.
     */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val executor: Executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity, executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    // the crypto session is now open; sign inside this callback
                    try {
                        onSuccess()
                    } catch (e: Exception) {
                        onError("signing failed: ${e.message}")
                    }
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    if (code == BiometricPrompt.ERROR_USER_CANCELED ||
                        code == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        onError("canceled")
                    } else {
                        onError(msg.toString())
                    }
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG
                    or BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .setConfirmationRequired(false)
            .build()
        prompt.authenticate(info)
    }
}
