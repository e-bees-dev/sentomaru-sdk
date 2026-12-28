package br.com.ebees.sentomaru.lab.tecnicas.sms

import android.app.Activity
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.IBinder

/**
 * #914: the components the SMS role asks of a default SMS app, all no-ops. The app never reads, keeps, sends or forwards a
 * message: it only has to be eligible, so that `cmd role add-role-holder android.app.role.SMS` makes it the default SMS app
 * in the AVD of the `rasp-emulator` job. Lab only, never published.
 */
class ComposeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        finish()
    }
}

/** SMS_DELIVER: dropped. */
class SmsDeliverReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = Unit
}

/** WAP_PUSH_DELIVER (MMS): dropped. */
class MmsDeliverReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = Unit
}

/** RESPOND_VIA_MESSAGE: stops at once, sends nothing. */
class RespondViaMessageService : Service() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
