package il.antispam.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/** Sees every incoming SMS (with the real sender number) and classifies it. */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val parts = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        val appContext = context.applicationContext
        val pending = goAsync()
        Thread {
            try {
                // Long SMS arrive split into parts; stitch them per sender.
                val bySender = parts.filterNotNull().groupBy { it.originatingAddress ?: it.displayOriginatingAddress ?: "" }
                for ((sender, msgs) in bySender) {
                    val body = msgs.joinToString("") { it.messageBody ?: "" }
                    if (body.isNotBlank()) Intake.process(appContext, sender, body, fromNotification = false)
                }
            } finally {
                pending.finish()
            }
        }.start()
    }
}
