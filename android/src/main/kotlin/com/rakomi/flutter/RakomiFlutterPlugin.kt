package com.rakomi.flutter

import android.os.Handler
import android.os.Looper
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Answers the `rakomi_flutter/dpop` channel: creates, uses and deletes the
 * DPoP key in Android Keystore. Keystore work runs on one background thread,
 * so calls for the same alias never race; results go back on the main thread.
 */
class RakomiFlutterPlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private var channel: MethodChannel? = null
    private var executor: ExecutorService? = null
    private val mainThread = Handler(Looper.getMainLooper())

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        executor = Executors.newSingleThreadExecutor()
        channel = MethodChannel(binding.binaryMessenger, CHANNEL).also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel?.setMethodCallHandler(null)
        channel = null
        executor?.shutdown()
        executor = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("alias")
        if (alias == null || !DpopKeystore.isDpopAlias(alias)) {
            result.error("invalid_alias", "not a DPoP key alias", null)
            return
        }
        val work: () -> Any? = when (call.method) {
            "generateSessionKey" -> { -> DpopKeystore.publicCoordinates(alias) }
            "sign" -> {
                val input = call.argument<ByteArray>("signingInput")
                if (input == null) {
                    result.error("invalid_argument", "signingInput is required", null)
                    return
                }
                { -> DpopKeystore.sign(alias, input) }
            }
            "keyBacking" -> { -> DpopKeystore.backing(alias) }
            "destroySessionKey" -> { -> DpopKeystore.destroy(alias); null }
            else -> {
                result.notImplemented()
                return
            }
        }
        val background = executor
        if (background == null) {
            result.error("detached", "the plugin is not attached to an engine", null)
            return
        }
        background.execute {
            try {
                val value = work()
                mainThread.post { result.success(value) }
            } catch (e: Exception) {
                mainThread.post { result.error("keystore_error", e.javaClass.simpleName, null) }
            }
        }
    }

    private companion object {
        const val CHANNEL = "rakomi_flutter/dpop"
    }
}
