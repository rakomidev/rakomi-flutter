package com.rakomi.flutter

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.security.keystore.KeyInfo
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * The DPoP key in Android Keystore: P-256, signing only, non-exportable, kept
 * under its alias until [destroy]. Created in StrongBox when the device has
 * one, otherwise in the keystore's trusted environment (also when StrongBox
 * refuses the key). Creation is serialized across the whole process, so two
 * callers never create two keys under one alias. [backing] reads where the key
 * actually is.
 */
internal object DpopKeystore {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS_PREFIX = "com.rakomi.dpop."

    fun isDpopAlias(alias: String): Boolean = alias.length > ALIAS_PREFIX.length && alias.startsWith(ALIAS_PREFIX)

    /** The public point of the key under [alias], created when there is none. */
    @Synchronized
    fun publicCoordinates(alias: String): Map<String, String> {
        val keyStore = keyStore()
        val existing = keyStore.getCertificate(alias)?.publicKey as? ECPublicKey
        val publicKey = existing ?: generate(alias)
        return mapOf(
            "x" to base64UrlNoPad(EcdsaEncoding.fixed32(publicKey.w.affineX)),
            "y" to base64UrlNoPad(EcdsaEncoding.fixed32(publicKey.w.affineY)),
        )
    }

    /** An ES256 signature over [input] as raw `R‖S`; fails when there is no key. */
    fun sign(alias: String, input: ByteArray): ByteArray {
        val privateKey = keyStore().getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("no DPoP key under this alias")
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(input)
            sign()
        }
        return EcdsaEncoding.derToRaw(signature)
    }

    /**
     * Where the key under [alias] is kept, read from the key itself: `strongBox`,
     * `trustedEnvironment`, `software`, `secureHardware` (secure hardware that
     * Android before 12 does not name, or names as unknown), or `unknown`;
     * null when there is no key.
     */
    fun backing(alias: String): String? {
        val privateKey = keyStore().getKey(alias, null) as? PrivateKey ?: return null
        val info = KeyFactory.getInstance(privateKey.algorithm, PROVIDER).getKeySpec(privateKey, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "trustedEnvironment"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "secureHardware"
                else -> "unknown"
            }
        }
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) "secureHardware" else "software"
    }

    fun destroy(alias: String) {
        val keyStore = keyStore()
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    private fun generate(alias: String): ECPublicKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generate(alias, strongBox = true)
            } catch (_: ProviderException) {
                // No StrongBox, or StrongBox refused the key (StrongBoxUnavailableException is one
                // kind): the keystore's trusted environment holds it.
                // A delete that fails leaves the entry for the key below to replace (same alias).
                try {
                    keyStore().run { if (containsAlias(alias)) deleteEntry(alias) }
                } catch (_: KeyStoreException) {
                }
            }
        }
        return generate(alias, strongBox = false)
    }

    private fun generate(alias: String, strongBox: Boolean): ECPublicKey {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        generator.initialize(spec)
        return generator.generateKeyPair().public as ECPublicKey
    }

    private fun base64UrlNoPad(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
}
