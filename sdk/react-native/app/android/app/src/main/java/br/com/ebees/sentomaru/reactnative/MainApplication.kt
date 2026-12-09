package br.com.ebees.sentomaru.reactnative

import android.app.Application
import com.facebook.react.PackageList
import com.facebook.react.ReactApplication
import com.facebook.react.ReactHost
import com.facebook.react.ReactNativeApplicationEntryPoint.loadReactNative
import com.facebook.react.defaults.DefaultReactHost.getDefaultReactHost

class MainApplication : Application(), ReactApplication {

  override val reactHost: ReactHost by lazy {
    getDefaultReactHost(
      context = applicationContext,
      packageList =
        PackageList(this).packages.apply {
          // the Sentomaru module is compiled into this app (app/build.gradle), so it is added by hand.
          add(SentomaruPackage())
          // laboratório de eventos (app/lab): log com tag, lab.log, extras do Intent e lab-config.json.
          add(SentomaruLabPackage())
        },
    )
  }

  override fun onCreate() {
    super.onCreate()
    loadReactNative(this)
  }
}
