package br.com.ebees.sentomaru.reactnative

import android.content.Context
import com.facebook.react.modules.network.OkHttpClientFactory
import com.facebook.react.modules.network.OkHttpClientProvider
import okhttp3.OkHttpClient

/**
 * G14: React Native's networking module (`fetch`, `XMLHttpRequest`) builds its OkHttp client through
 * [OkHttpClientProvider]; this factory builds the same client React Native would ([OkHttpClientProvider.createClientBuilder])
 * and applies [SentomaruNetworkPins] to it.
 *
 * Install it in `MainApplication.onCreate`, before React Native starts (the networking module asks for its client once):
 * ```kotlin
 * SentomaruPinnedOkHttpClientFactory.install(this, pinningSectionJson) // the profile's `network-pinning` section
 * ```
 * Only clients created through the provider after the call are covered: a WebView, a WebSocket or image client built
 * elsewhere, or a library with its own OkHttp client, are not. A factory the app set before is replaced.
 */
class SentomaruPinnedOkHttpClientFactory(
    private val context: Context,
    val pins: SentomaruNetworkPins,
) : OkHttpClientFactory {
    override fun createNewNetworkModuleClient(): OkHttpClient =
        pins.applyTo(OkHttpClientProvider.createClientBuilder(context)).build()

    companion object {
        /** Parses [profileSectionJson] (fails with [IllegalArgumentException] naming the field) and installs the factory. */
        @JvmStatic
        fun install(context: Context, profileSectionJson: String): SentomaruNetworkPins {
            val pins = SentomaruNetworkPins.fromProfileSection(profileSectionJson)
            OkHttpClientProvider.setOkHttpClientFactory(SentomaruPinnedOkHttpClientFactory(context.applicationContext, pins))
            return pins
        }
    }
}
