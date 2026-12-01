package br.com.ebees.sentomaru.reactnative

import android.os.Bundle
import android.os.Debug
import com.facebook.react.ReactActivity
import com.facebook.react.ReactActivityDelegate
import com.facebook.react.defaults.DefaultNewArchitectureEntryPoint.fabricEnabled
import com.facebook.react.defaults.DefaultReactActivityDelegate

class MainActivity : ReactActivity() {

  /**
   * Returns the name of the main component registered from JavaScript. This is used to schedule
   * rendering of the component.
   */
  // D-05d (só laboratório, só emulador): `--ez d05dwait true` faz uma thread esperar um depurador (`jdwp_waiting`), como a do app nativo.
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    if (intent?.getBooleanExtra("d05dwait", false) == true) {
      Thread({ Debug.waitForDebugger() }, "d05d-wait").apply { isDaemon = true }.start()
    }
  }

  override fun getMainComponentName(): String = "SentomaruRn"

  /**
   * Returns the instance of the [ReactActivityDelegate]. We use [DefaultReactActivityDelegate]
   * which allows you to enable New Architecture with a single boolean flags [fabricEnabled]
   */
  override fun createReactActivityDelegate(): ReactActivityDelegate =
      DefaultReactActivityDelegate(this, mainComponentName, fabricEnabled)
}
