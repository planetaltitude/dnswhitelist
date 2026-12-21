package dev.dnswhitelist.app.crypto

import android.content.Context
import android.hardware.usb.UsbManager
import android.util.Log
import com.yubico.yubikit.android.transport.usb.UsbYubiKeyDevice
import com.yubico.yubikit.core.keys.PublicKeyValues
import com.yubico.yubikit.core.smartcard.SmartCardConnection
import com.yubico.yubikit.openpgp.KeyRef
import com.yubico.yubikit.openpgp.OpenPgpSession

/**
 * The card REJECTED the PIN — the caller must invalidate its cache: a
 * proven-wrong cached PIN must never be retried (each retry burns one
 * of the card's 3 attempts).
 */
class OpenPgpPinRejected(message: String, cause: Throwable? = null) :
    java.io.IOException(message, cause)

/**
 * The YubiKit backend for the OpenPGP card ops over USB-OTG — the
 * offlinepass-proven direct-card path (no OpenKeyChain in the process):
 *
 *  - [decKeyId] / [enrollDecRecipient]: the DEC slot's public reads (no
 *    PIN, no touch) — the enrollment source.
 *  - [decryptEnvelopeBytes]: the card recovers the session key (PSO:DEC
 *    on the DECRYPTION slot); BouncyCastle's bcpg does all the OpenPGP
 *    framing ([OpenPgpCardCrypto]).
 *
 * THE OP ORDER IS LOAD-BEARING: the public-key reads run BEFORE the PIN
 * verify, and the verify itself uses the "extended" flavor (YubiKit's
 * `verifyUserPin(pin, true)`, P2=0x82): with the plain signature-only
 * flavor (P2=0x81) the verify returns 9000 but PSO:DEC answers APDU
 * 0x6982 "security status not satisfied" — measured on-device by
 * offlinepass on a card whose DEC slot is RSA-4096. Verifying LAST makes
 * the PSO:DEC the very next command after the 9000.
 *
 * The card's touch policy applies on the hardware side (the DEC slot's
 * UIF): [touch] wraps the card op in the caller's touch prompt.
 *
 * The pre-check ([OpenPgpCardCrypto.pkeskKeyIds]) makes a wrong card
 * fail BY NAME before the PIN — with MULTIPLE enrolled recipients the
 * plugged card may be one of several: it only needs to own ONE of the
 * envelope's PKESKs (the dispatch then opens the message through it).
 */
object YubiKeyCard {

    init {
        // The connection handlers (SmartCard/OTP/FIDO) are registered into
        // ConnectionManager's static registry by UsbYubiKeyManager's class
        // initializer. Constructing UsbYubiKeyDevice DIRECTLY (as this
        // object does, without the manager's attach listener) skips that
        // class entirely — and openConnection then fails with
        // "Unsupported connection type". Touch the manager class once so
        // the registry is populated.
        runCatching {
            Class.forName(
                "com.yubico.yubikit.android.transport.usb.UsbYubiKeyManager")
        }
    }

    private const val TAG = "YubiKeyCard"
    private const val YUBICO_VENDOR_ID = 0x1050
    private const val ACTION_USB_PERMISSION = "dev.dnswhitelist.app.USB_PERMISSION"

    /** THE BLANK-CARD MESSAGE: the OpenPGP applet answers but holds NO
     *  GPG key (the fingerprint DO absent or the spec's all-zero shape).
     *  The fix is the card's OpenPGP initialization (from Linux gpg or
     *  OpenKeyChain). */
    const val BLANK_CARD_MESSAGE: String =
        "The security key has no GPG key set (it may have other keys) — " +
            "it is new/uninitialized for OpenPGP. Initialize a key set on the " +
            "YubiKey first."

    /** The DECRYPTION-slot fingerprint state: BLANK when absent or the
     *  spec's 20-zero-bytes shape (a factory-new card — without this the
     *  all-zero pass used to enroll recipient id 0). */
    fun isBlankFingerprint(fp: ByteArray?): Boolean =
        fp == null || fp.size < 20 || fp.all { it.toInt() == 0 }

    /** The connected YubiKey (the Yubico vendor id), or null. */
    fun findDevice(context: Context): android.hardware.usb.UsbDevice? {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: return null
        return usbManager.deviceList.values.firstOrNull { it.vendorId == YUBICO_VENDOR_ID }
    }

    /** The attached-device diagnostic string — or "(no YubiKey
     *  enumerated)" / the USB permission state. The settings UI shows
     *  this when a scan finds nothing. */
    fun deviceInfo(context: Context): String {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: return "no USB service"
        val devices = usbManager.deviceList
        val yubi = devices.values.firstOrNull { it.vendorId == YUBICO_VENDOR_ID }
            ?: return "no YubiKey enumerated (${devices.size} USB devices)"
        return "${yubi.deviceName} vid=${"%04x".format(yubi.vendorId)} " +
            "pid=${"%04x".format(yubi.productId)} " +
            "permission=${usbManager.hasPermission(yubi)}"
    }

    /** Fires the system's USB permission dialog for the YubiKey (the
     *  one-time grant every USB host app needs). Returns true immediately
     *  when already granted; otherwise registers a one-shot receiver and
     *  invokes [onResult] once the user taps Allow/Deny. */
    fun requestUsbPermission(
        activity: android.app.Activity,
        onResult: ((Boolean) -> Unit)? = null,
    ): Boolean {
        val usbManager = activity.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: return false
        val device = findDevice(activity) ?: return false
        if (usbManager.hasPermission(device)) return true
        if (onResult != null) {
            val receiver = object : android.content.BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: android.content.Intent) {
                    runCatching { activity.unregisterReceiver(this) }
                    val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    onResult(granted)
                }
            }
            val filter = android.content.IntentFilter(ACTION_USB_PERMISSION)
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                activity.registerReceiver(receiver, filter)
            }
        }
        val pi = android.app.PendingIntent.getBroadcast(
            activity, 0,
            android.content.Intent(ACTION_USB_PERMISSION).setPackage(activity.packageName),
            android.app.PendingIntent.FLAG_MUTABLE,
        )
        usbManager.requestPermission(device, pi)
        return false
    }

    private fun requirePermission(context: Context): Pair<android.hardware.usb.UsbDevice, UsbManager> {
        val device = findDevice(context)
            ?: throw java.io.IOException("no YubiKey connected")
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
            ?: throw java.io.IOException("USB service unavailable")
        if (!usbManager.hasPermission(device)) {
            throw java.io.IOException("USB permission not granted for the YubiKey")
        }
        return Pair(device, usbManager)
    }

    private inline fun <T> withSession(context: Context, block: (OpenPgpSession) -> T): T {
        val (device, usbManager) = requirePermission(context)
        val ykDevice = UsbYubiKeyDevice(usbManager, device)
        val connection = ykDevice.openConnection(SmartCardConnection::class.java)
        try {
            val session = OpenPgpSession(connection as SmartCardConnection)
            try {
                return block(session)
            } finally {
                session.close()
            }
        } finally {
            runCatching { connection.close() }
        }
    }

    /** The card's OpenPGP serial number — the PHYSICAL key's stable id
     *  (the last 4 bytes of the AID). Requires the USB permission; no
     *  PIN, no touch. THE CARD IDENTITY the settings page displays. */
    fun cardSerial(context: Context): Int? = try {
        withSession(context) { session -> session.aid.serial }
    } catch (e: Exception) {
        Log.w(TAG, "cardSerial failed: ${e.message}")
        null
    }

    /** The DECRYPTION slot's key id — an unauthenticated read (no PIN,
     *  no touch). The id = the v4 fingerprint's low half — the same id
     *  the PKESKs name. */
    fun decKeyId(context: Context): Long {
        return withSession(context) { session ->
            val decFp = session.applicationRelatedData.discretionary
                .getFingerprint(KeyRef.DEC)
            if (decFp == null || isBlankFingerprint(decFp)) {
                throw java.io.IOException(BLANK_CARD_MESSAGE)
            }
            (12 until 20).fold(0L) { acc, k ->
                (acc shl 8) or (decFp[k].toLong() and 0xFF)
            }
        }
    }

    /** One enrolled recipient's display identity: the card serial, the
     *  DEC slot's key id, and the fingerprint hex. */
    data class RecipientIdentity(
        val serial: Int,
        val keyId: Long,
        val fingerprintHex: String,
    )

    /**
     * Reads the plugged card's DEC slot identity (no PIN, no touch).
     * Throws [java.io.IOException] with the human reason (no device, no
     * USB permission, blank card).
     */
    fun decIdentity(context: Context): RecipientIdentity {
        return withSession(context) { session ->
            val decFp = session.applicationRelatedData.discretionary
                .getFingerprint(KeyRef.DEC)
            if (decFp == null || isBlankFingerprint(decFp)) {
                throw java.io.IOException(BLANK_CARD_MESSAGE)
            }
            val decId = (12 until 20).fold(0L) { acc, k ->
                (acc shl 8) or (decFp[k].toLong() and 0xFF)
            }
            RecipientIdentity(
                serial = session.aid.serial,
                keyId = decId,
                fingerprintHex = decFp.joinToString("") { "%02X".format(it) },
            )
        }
    }

    /**
     * Enrolls the plugged card's DEC slot as a recipient: the slot's raw
     * public key + the card's own creation time = a v4 public-key packet
     * ([OpenPgpCardCrypto.recipientKeyFromRaw] for RSA,
     * [OpenPgpCardCrypto.recipientKeyFromEc] for ECDH with the
     * curve-derived RFC 6637 KDF parameters — gpg's own curve mapping).
     * THE SELF-CHECK: the constructed fingerprint must equal the card's
     * reported one — a wrong time or an applet quirk = the loud failure,
     * never a recipient nobody can decrypt.
     *
     * Returns the constructed key + its identity (the caller persists
     * the armored record).
     */
    data class EnrolledKey(val key: org.bouncycastle.openpgp.PGPPublicKey, val identity: RecipientIdentity)

    fun enrollDecRecipient(context: Context): EnrolledKey {
        return withSession(context) { session ->
            val decFp = session.applicationRelatedData.discretionary
                .getFingerprint(KeyRef.DEC)
            if (decFp == null || isBlankFingerprint(decFp)) {
                throw java.io.IOException(BLANK_CARD_MESSAGE)
            }
            val decId = (12 until 20).fold(0L) { acc, k ->
                (acc shl 8) or (decFp[k].toLong() and 0xFF)
            }
            val identity = RecipientIdentity(
                serial = session.aid.serial,
                keyId = decId,
                fingerprintHex = decFp.joinToString("") { "%02X".format(it) },
            )
            val pub = session.getPublicKey(KeyRef.DEC)
            val creationSecs = session.applicationRelatedData.discretionary
                .getGenerationTime(KeyRef.DEC)
            Log.i(TAG, "enrollDecRecipient: card=${identity.serial} keyId=0x%016X pub=${pub.javaClass.simpleName} created=$creationSecs".format(decId))
            val pubKey = when (pub) {
                is PublicKeyValues.Rsa -> OpenPgpCardCrypto.recipientKeyFromRaw(
                    pub.modulus, pub.publicExponent, creationSecs)
                is PublicKeyValues.Ec -> {
                    // The curve OID + the point; the KDF params follow
                    // gpg's curve→(hash, sym) mapping — the fingerprint
                    // self-check below refuses the recipient when the
                    // card's key was generated with non-default params.
                    // (YubiKit's EllipticCurveValues.getOid() is
                    // package-private — the OID map here is explicit.)
                    val (hash, sym) = kdfParamsFor(pub.curveParams)
                    OpenPgpCardCrypto.recipientKeyFromEc(
                        curveOid(pub.curveParams), pub.encodedPoint, creationSecs, hash, sym)
                }
                is PublicKeyValues.Cv25519 -> {
                    // Curve25519 (X25519) ECDH: OpenPGP prefixes 0x40 to the
                    // 32-byte point, OID = Cryptlib curvey25519 (1.3.6.1.4.1.3029.1.5.1)
                    OpenPgpCardCrypto.recipientKeyFromX25519(pub.bytes, creationSecs)
                }
                else -> throw java.io.IOException(
                    "the DECRYPTION slot key type is unsupported (${pub.javaClass.simpleName})")
            }
            if (!pubKey.fingerprint.contentEquals(decFp)) {
                val got = pubKey.fingerprint?.joinToString("") { "%02x".format(it) }
                Log.w(TAG, "enrollDecRecipient: fingerprint mismatch (constructed $got)")
                throw java.io.IOException(
                    "The constructed key does not match the card's fingerprint " +
                        "— refusing to add a recipient the card may not decrypt " +
                        "(export the public key from gpg and import it instead)")
            }
            Log.i(TAG, "enrollDecRecipient: OK card=${identity.serial} fp=${identity.fingerprintHex.take(16)}…")
            EnrolledKey(pubKey, identity)
        }
    }

    /** gpg's ECDH KDF parameter mapping (gnupg's ecdh.c
     *  pk_ecdh_default_params): curve size → (digest, symmetric wrap).
     *  The tag numbers are the RFC 4880 registries (8=SHA-256, 9=SHA-384,
     *  10=SHA-512; 7=AES-128, 8=AES-192, 9=AES-256). */
    /** The YubiKit curve → the SSH curve name (the wire's "nistpNNN"). */
    fun curveSshName(curve: com.yubico.yubikit.core.keys.EllipticCurveValues): String = when (curve) {
        com.yubico.yubikit.core.keys.EllipticCurveValues.SECP256R1 -> "nistp256"
        com.yubico.yubikit.core.keys.EllipticCurveValues.SECP384R1 -> "nistp384"
        com.yubico.yubikit.core.keys.EllipticCurveValues.SECP521R1 -> "nistp521"
        else -> throw java.io.IOException(
            "the curve ${curve.name} has no SSH mapping (only the NIST curves do)")
    }

    /** The AUTH slot's full OpenSSH line — "ecdsa-sha2-nistpNNN AAAA…
     *  dnswhitelist-<holder|serial>" — the deploy key the user pastes
     *  into GitHub. Unauthenticated reads only (no PIN, no touch).
     *  Ported from offlinepass's slotSshLine (useAut=true — the SSH
     *  identity lives in the AUTHENTICATION slot; the SIG slot stays
     *  free for the OpenPGP signing). */
    fun authSshLine(context: Context): String {
        return withSession(context) { session ->
            val fp = runCatching {
                session.applicationRelatedData.discretionary.getFingerprint(KeyRef.AUT)
            }.getOrNull()
            if (isBlankFingerprint(fp)) {
                throw java.io.IOException(
                    "the card's AUTHENTICATION slot is empty — it carries no SSH key")
            }
            val holder = runCatching {
                parseHolderName(session.getData(0x0065))
            }.getOrNull()
            val comment = "dnswhitelist-" +
                (holder?.takeIf { it.isNotBlank() }?.replace(' ', '-')
                    ?: (fp?.let { f ->
                        "%04X".format(((f[18].toInt() and 0xFF) shl 8) or (f[19].toInt() and 0xFF))
                    } ?: "key"))
            val pub = session.getPublicKey(KeyRef.AUT)
            Log.i(TAG, "authSshLine: card=${session.aid.serial} pub=${pub.javaClass.simpleName}")
            when (pub) {
                is PublicKeyValues.Rsa -> SshWire.rsaSshLine(pub.modulus, pub.publicExponent, comment)
                is PublicKeyValues.Ec -> SshWire.ecSshLine(curveSshName(pub.curveParams), pub.encodedPoint, comment)
                is PublicKeyValues.Cv25519 -> {
                    // Ed25519 (EdDSA): the blob = string("ssh-ed25519") + string(the 32B point)
                    val blob = SshWire.sshString("ssh-ed25519".toByteArray()) +
                        SshWire.sshString(pub.bytes)
                    "ssh-ed25519 " + java.util.Base64.getEncoder().encodeToString(blob) + " " + comment
                }
                else -> throw java.io.IOException(
                    "the AUTH slot key type is unsupported for SSH (${pub.javaClass.simpleName})")
            }
        }
    }

    /** The cardholder name from DO 0x0065 (unauthenticated): gpg's
     *  "SURNAME<<Given" convention → "Given Surname". Null when empty. */
    private fun parseHolderName(raw: ByteArray?): String? {
        if (raw == null) return null
        val name = raw.take(39)
            .map { b -> if (b == '<'.code.toByte()) ' ' else (b.toInt() and 0xFF).toChar() }
            .joinToString("").trim()
        return name.ifEmpty { null }
    }

    /**
     * The SSH userauth signature via the card's AUTHENTICATION slot —
     * the offlinepass-proven direct-card path (no OpenKeyChain). THE OP
     * ORDER: the unauthenticated which-key read (the live AUTH
     * fingerprint — a mismatch with [expectedFingerprint] REFUSES to
     * sign by name, never spending a PIN attempt), then the PIN verify
     * (extended=true = P2=0x82 = the "other use" flavor the AUT slot's
     * INTERNAL AUTHENTICATE requires), then the card op:
     *  - RSA: the padded DigestInfo challenge → session.authenticate
     *    (RSA-2048 fits; RSA-4096 = the 0x6581 transport dead end);
     *  - EC: the RAW digest → session.authenticate → the DER (r, s);
     *  - Ed25519: the raw material → session.authenticate → 64B R||S.
     *
     * Returns the RAW card output; the caller wraps it into the SSH
     * blob per the algorithm ([SshWire.ecdsaSshSigValue] for the EC
     * case). [payload] = the RSA-shaped DigestInfo (the callers build
     * it without branching on the key type — the EC/Ed25519 branches
     * strip/ignore it here).
     */
    fun sshSign(
        context: Context,
        pin: CharArray,
        payload: ByteArray,
        expectedFingerprint: String? = null,
    ): Pair<String, ByteArray> {
        val (device, usbManager) = requirePermission(context)
        val ykDevice = UsbYubiKeyDevice(usbManager, device)
        val connection = ykDevice.openConnection(SmartCardConnection::class.java)
        try {
            val session = OpenPgpSession(connection as SmartCardConnection)
            try {
                Log.i(TAG, "yubikit: applet=${session.getVersion()} — the SSH sign")
                val slotPub = runCatching { session.getPublicKey(KeyRef.AUT) }.getOrNull()
                val liveFp: String = when (val pub = slotPub) {
                    is PublicKeyValues.Rsa ->
                        SshWire.fingerprintOf(SshWire.rsaSshLine(pub.modulus, pub.publicExponent, ""))
                    is PublicKeyValues.Ec ->
                        SshWire.fingerprintOf(SshWire.ecSshLine(curveSshName(pub.curveParams), pub.encodedPoint, ""))
                    is PublicKeyValues.Cv25519 -> {
                        val blob = SshWire.sshString("ssh-ed25519".toByteArray()) +
                            SshWire.sshString(pub.bytes)
                        "SHA256:" + java.util.Base64.getEncoder().withoutPadding()
                            .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(blob))
                    }
                    else -> "unreadable/" + (slotPub?.javaClass?.simpleName ?: "empty")
                }
                if (expectedFingerprint != null && liveFp != expectedFingerprint) {
                    Log.w(TAG, "refusing to sign: live=$liveFp expected=$expectedFingerprint")
                    throw java.io.IOException(
                        "refusing to sign: the card's AUTH key is $liveFp, expected " +
                            "$expectedFingerprint — wrong card or stale enrollment")
                }
                // THE VERIFY = THE "OTHER USE" FLAVOR (extended=true,
                // P2=0x82) — the AUT slot's INTERNAL AUTHENTICATE access
                // condition; the signature-only verify (P2=0x81) answers
                // 9000 but the authenticate then fails 0x6982.
                try {
                    session.verifyUserPin(pin, true)
                } catch (e: com.yubico.yubikit.core.application.InvalidPinException) {
                    val left = runCatching { session.pinStatus.attemptsUser }.getOrDefault(-1)
                    val msg = if (left >= 0) "wrong OpenPGP PIN — $left attempt(s) left before the key locks"
                              else "wrong OpenPGP PIN"
                    throw OpenPgpPinRejected(msg, e)
                }
                Log.i(TAG, "yubikit: PIN verified — INTERNAL AUTHENTICATE on the AUTH slot (touch if the LED blinks)")
                val raw: ByteArray = when (val pub = slotPub) {
                    is PublicKeyValues.Rsa -> {
                        val modulusLen = (pub.modulus.bitLength() + 7) / 8
                        require(payload.size <= modulusLen) {
                            "the payload (${payload.size}B) exceeds the AUT modulus (${modulusLen}B)"
                        }
                        val block = ByteArray(modulusLen) { 0 }
                        payload.copyInto(block, modulusLen - payload.size)
                        try {
                            session.authenticate(block)
                        } catch (e: com.yubico.yubikit.core.smartcard.ApduException) {
                            if (e.sw.toInt() == 0x6581) {
                                throw java.io.IOException(
                                    "the AUTH slot answered 0x6581 (command too long): an RSA-" +
                                        "${pub.modulus.bitLength()} challenge exceeds this USB " +
                                        "transport's INTERNAL AUTHENTICATE limit — use an EC " +
                                        "or RSA-2048 AUTH key", e)
                            }
                            throw e
                        }
                    }
                    is PublicKeyValues.Ec -> {
                        // ECDSA: BOTH operations take the RAW digest — the
                        // DigestInfo the RSA path built is stripped here.
                        val hash = SshRsaPkcs1.digestWithin(payload)
                            ?: throw java.io.IOException(
                                "the EC slot needs the hashed payload — an unrecognized DigestInfo")
                        require(hash.size * 8 <= pub.curveParams.bitLength) {
                            "the digest exceeds the ${pub.curveParams.bitLength}-bit key"
                        }
                        session.authenticate(hash)
                    }
                    is PublicKeyValues.Cv25519 -> {
                        // Ed25519: PureEdDSA over the RAW material.
                        session.authenticate(payload)
                    }
                    else -> throw java.io.IOException(
                        "the AUTH slot's key type is unsupported for SSH auth")
                }
                val algName = when (slotPub) {
                    is PublicKeyValues.Rsa -> "ssh-rsa"
                    is PublicKeyValues.Ec -> "ecdsa-sha2-" + curveSshName(slotPub.curveParams)
                    is PublicKeyValues.Cv25519 -> "ssh-ed25519"
                    else -> "ssh-rsa"
                }
                return Pair(algName, raw)
            } finally {
                session.close()
            }
        } finally {
            runCatching { connection.close() }
        }
    }

    private fun kdfParamsFor(curve: com.yubico.yubikit.core.keys.EllipticCurveValues): Pair<Int, Int> {
        return when (curve.bitLength) {
            in 0..256 -> Pair(8, 7)   // SHA-256, AES-128
            384 -> Pair(9, 8)         // SHA-384, AES-192
            else -> Pair(10, 9)       // SHA-512, AES-256
        }
    }

    /** The RFC 4880 curve OIDs for the OpenPGP-capable YubiKey curves
     *  (YubiKit's EllipticCurveValues.getOid() is package-private — the
     *  map is explicit; the fingerprint self-check at enrollment catches
     *  any wrong entry, so an error here fails loudly, never silently). */
    private fun curveOid(curve: com.yubico.yubikit.core.keys.EllipticCurveValues): String {
        return when (curve) {
            com.yubico.yubikit.core.keys.EllipticCurveValues.SECP256R1 -> "1.2.840.10045.3.1.7"
            com.yubico.yubikit.core.keys.EllipticCurveValues.SECP384R1 -> "1.3.132.0.34"
            com.yubico.yubikit.core.keys.EllipticCurveValues.SECP521R1 -> "1.3.132.0.35"
            com.yubico.yubikit.core.keys.EllipticCurveValues.SECP256K1 -> "1.3.132.0.10"
            com.yubico.yubikit.core.keys.EllipticCurveValues.BrainpoolP256R1 -> "1.3.36.3.3.2.8.1.1.7"
            com.yubico.yubikit.core.keys.EllipticCurveValues.BrainpoolP384R1 -> "1.3.36.3.3.2.8.1.1.11"
            com.yubico.yubikit.core.keys.EllipticCurveValues.BrainpoolP512R1 -> "1.3.36.3.3.2.8.1.1.13"
            com.yubico.yubikit.core.keys.EllipticCurveValues.X25519 ->
                org.bouncycastle.asn1.cryptlib.CryptlibObjectIdentifiers.curvey25519.id
            else -> throw java.io.IOException(
                "the DECRYPTION slot curve is not OpenPGP-capable (${curve.name})")
        }
    }

    /**
     * Decrypts an OpenPGP message with the plugged card's DECRYPTION
     * slot, returning the original plaintext.
     *
     * [pin] = the OpenPGP user PIN (verified on the applet just before
     * the decrypt). [log] = the diagnostics channel (breadcrumbs must
     * land in the pullable log). [touch] wraps the card operation
     * (PSO:DEC) in the caller's touch prompt. [softwareDecryptors] maps
     * a recipient key id to a software decryptor (tests; a matching card
     * costs one op, a card-less envelope opens through the software
     * layer).
     */
    fun decryptEnvelopeBytes(
        context: Context,
        msgBytes: ByteArray,
        pin: CharArray,
        log: (String) -> Unit,
        touch: ((() -> ByteArray) -> ByteArray),
        softwareDecryptors: Map<Long, org.bouncycastle.openpgp.operator.PublicKeyDataDecryptorFactory> = emptyMap(),
    ): ByteArray {
        val (_, usbManager) = requirePermission(context)
        log("yubikit-decrypt: opening SmartCardConnection")
        Log.i(TAG, "yubikit: opening SmartCardConnection for the decrypt")
        val ykDevice = UsbYubiKeyDevice(usbManager, requirePermission(context).first)
        val connection = ykDevice.openConnection(SmartCardConnection::class.java)
        try {
            val session = OpenPgpSession(connection as SmartCardConnection)
            try {
                log("yubikit-decrypt: applet=${session.getVersion()}")
                // The DEC slot's fingerprint → the PKESK dispatch id (an
                // unauthenticated read; the key id = the fp's low half).
                val decFp = session.applicationRelatedData.discretionary
                    .getFingerprint(KeyRef.DEC)
                if (decFp == null || isBlankFingerprint(decFp)) {
                    // A blank card cannot decrypt — name the cause
                    // instead of the later wrong-card PKESK failure.
                    val msg = BLANK_CARD_MESSAGE
                    log("yubikit-decrypt: $msg")
                    Log.w(TAG, "yubikit: $msg")
                    throw java.io.IOException(msg)
                }
                val decKeyId = (12 until 20).fold(0L) { acc, k ->
                    (acc shl 8) or (decFp[k].toLong() and 0xFF)
                }
                // The ciphertext's wire length: RSA = the modulus length
                // (the zero-padded MPI); EC = the ephemeral point (65
                // bytes for P-256, NO padding — the card performs the
                // RFC 6637 KDF + the AES-key-unwrap and returns the plain
                // session data).
                val (commandLen, padded, isX25519) = when (val pub = session.getPublicKey(KeyRef.DEC)) {
                    is PublicKeyValues.Rsa -> {
                        val modulusLen = (pub.modulus.bitLength() + 7) / 8
                        Triple(modulusLen, true, false)
                    }
                    is PublicKeyValues.Ec -> {
                        Triple(pub.encodedPoint.size, false, false)
                    }
                    is PublicKeyValues.Cv25519 -> {
                        Triple(32, false, true)
                    }
                    else -> throw java.io.IOException(
                        "the DECRYPTION slot key type is unsupported (${pub.javaClass.simpleName})")
                }
                log("yubikit-decrypt: DEC key id 0x%016X, command $commandLen bytes (${if (padded) "RSA-padded" else if (isX25519) "X25519" else "EC point"})".format(decKeyId))
                // THE CARD PRE-CHECK: the ciphertext's PKESK recipients vs
                // the live DEC key — a wrong card fails BY NAME here,
                // before the PIN (the decrypt could never open anyway;
                // the PIN attempt would be pure loss). With multiple
                // enrolled recipients a match on ANY PKESK passes.
                runCatching { OpenPgpCardCrypto.pkeskKeyIds(msgBytes) }.onSuccess { ids ->
                    if (ids.isNotEmpty() && decKeyId !in ids) {
                        val listed = ids.joinToString(", ") { "0x%016X".format(it) }
                        val msg = ("this export is encrypted to key(s) $listed; " +
                            "the attached card's DEC key is 0x%016X — wrong card?"
                            ).format(decKeyId)
                        log("yubikit-decrypt: $msg")
                        Log.w(TAG, "yubikit: $msg")
                        throw java.io.IOException(msg)
                    }
                }
                // THE VERIFY = THE "EXTENDED" FLAVOR: with extended=false
                // YubiKit verifies PW1 for SIGNATURE USE ONLY (P2=0x81) —
                // the PSO:DEC then fails with 0x6982 despite the verify's
                // own 9000. extended=true = P2=0x82 = the decrypt-capable
                // verify.
                try {
                    session.verifyUserPin(pin, true)
                } catch (e: com.yubico.yubikit.core.application.InvalidPinException) {
                    val left = runCatching { session.pinStatus.attemptsUser }.getOrDefault(-1)
                    val msg = if (left >= 0) "wrong OpenPGP PIN — $left attempt(s) left before the key locks"
                              else "wrong OpenPGP PIN"
                    log("yubikit-decrypt: $msg")
                    Log.w(TAG, "yubikit: $msg")
                    throw OpenPgpPinRejected(msg, e)
                }
                log("yubikit-decrypt: PIN verified (extended) — PSO:DEC next")
                val plain = OpenPgpCardCrypto.decrypt(msgBytes, longArrayOf(decKeyId),
                    softwareDecryptors = softwareDecryptors,
                    cardDecrypt = { mpiValue ->
                        if (padded) {
                            // RSA: the card wants the zero-padded MPI; the response
                            // = the PKCS#1 type-2 block (or the unpadded M on the
                            // newer applets — the factory handles both shapes).
                            val paddedBlock = ByteArray(commandLen) { 0 }
                            mpiValue.copyInto(paddedBlock, commandLen - mpiValue.size)
                            touch { session.decrypt(paddedBlock) }
                        } else if (isX25519) {
                            // X25519: the PKESK carries 0x40 || 32-byte point;
                            // OpenPGP cards take the bare 32-byte value.
                            val pt = if (mpiValue.size == 33 && mpiValue[0] == 0x40.toByte()) {
                                mpiValue.copyOfRange(1, 33)
                            } else mpiValue
                            touch { session.decrypt(pt) }
                        } else {
                            // ECDH: the card wants the bare ephemeral POINT (the
                            // MPI value, the 0x04-prefixed SEC1 encoding) and
                            // returns the plain session data (the card did the
                            // RFC 6637 KDF + the AES-key-unwrap internally).
                            touch { session.decrypt(mpiValue) }
                        }
                    })
                log("yubikit-decrypt: plaintext recovered (${plain.size}B)")
                Log.i(TAG, "yubikit: plaintext recovered (${plain.size}B)")
                return plain
            } finally {
                session.close()
            }
        } finally {
            runCatching { connection.close() }
        }
    }
}
