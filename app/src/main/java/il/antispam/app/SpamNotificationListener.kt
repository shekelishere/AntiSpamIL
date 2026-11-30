package il.antispam.app

import android.app.Notification
import android.os.Handler
import android.os.Looper
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationCompat
import il.antispam.engine.Source
import java.lang.ref.WeakReference

/**
 * Watches notifications from the phone's SMS app. When one is spam, it
 * removes the notification so the phone doesn't buzz. The message itself
 * still sits in the SMS inbox — only the default SMS app can delete it.
 *
 * During an SMS-bombing attack it can also switch the phone to
 * Do Not Disturb (priority only) and switch it back once the attack is over.
 */
class SpamNotificationListener : NotificationListenerService() {

    private val handler = Handler(Looper.getMainLooper())
    private val floodCheck = object : Runnable {
        override fun run() {
            val state = Repo.get(this@SpamNotificationListener).refreshFlood()
            if (state == null) onFloodOver() else handler.postDelayed(this, CHECK_EVERY_MS)
        }
    }

    override fun onListenerConnected() {
        current = WeakReference(this)
        // If the app was killed mid-attack, don't leave the phone muted forever.
        val repo = Repo.get(this)
        if (repo.weMuted && repo.refreshFlood() == null) unmute()
    }

    override fun onListenerDisconnected() {
        handler.removeCallbacks(floodCheck)
        if (current?.get() === this) current = null
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        try {
            handle(sbn)
        } catch (e: Exception) {
            // Never crash the listener: Android unbinds a listener that crashes.
        }
    }

    private fun handle(sbn: StatusBarNotification) {
        if (sbn.packageName == packageName || !isSmsApp(sbn.packageName)) return
        val n = sbn.notification ?: return
        if (n.flags and Notification.FLAG_GROUP_SUMMARY != 0) return

        val (sender, body) = extract(n) ?: return
        val result = Intake.process(applicationContext, sender, body, fromNotification = true) ?: return
        if (!result.verdict.isSpam) return

        cancelNotification(sbn.key)
        val repo = Repo.get(this)
        repo.markSilenced(result.entryId)

        if (result.verdict.source == Source.FLOOD) {
            val state = repo.refreshFlood()
            Notifier.showFlood(this, state?.silenced ?: 1)
            if (repo.settings.value.muteDuringFlood) mute()
            handler.removeCallbacks(floodCheck)
            handler.postDelayed(floodCheck, CHECK_EVERY_MS)
        } else {
            Notifier.showSilenced(this, result.entryId, sender, body)
        }
    }

    private fun mute() {
        val repo = Repo.get(this)
        if (repo.weMuted) return
        if (currentInterruptionFilter == INTERRUPTION_FILTER_ALL) {
            requestInterruptionFilter(INTERRUPTION_FILTER_PRIORITY)
            repo.weMuted = true
        }
    }

    private fun unmute() {
        val repo = Repo.get(this)
        if (!repo.weMuted) return
        // Only undo our own change; if the user changed DND meanwhile, leave it.
        if (currentInterruptionFilter == INTERRUPTION_FILTER_PRIORITY) {
            requestInterruptionFilter(INTERRUPTION_FILTER_ALL)
        }
        repo.weMuted = false
    }

    private fun onFloodOver() {
        handler.removeCallbacks(floodCheck)
        unmute()
        Notifier.clearFlood(this)
    }

    private fun isSmsApp(pkg: String): Boolean =
        pkg in KNOWN_SMS_APPS || pkg == Telephony.Sms.getDefaultSmsPackage(this)

    private fun extract(n: Notification): Pair<String, String>? {
        val extras = n.extras ?: return null
        val style = NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(n)
        val last = style?.messages?.lastOrNull()
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        val sender = last?.person?.name?.toString() ?: title ?: return null
        val body = last?.text?.toString()
            ?: extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?: extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: return null
        if (body.isBlank()) return null
        return sender to body
    }

    companion object {
        private const val CHECK_EVERY_MS = 60_000L
        private var current: WeakReference<SpamNotificationListener>? = null

        /** "Stop shield now" from the app: end the attack state and undo Do Not Disturb. */
        fun endFloodNow() {
            current?.get()?.let { it.handler.post { it.onFloodOver() } }
        }

        val KNOWN_SMS_APPS = setOf(
            "com.google.android.apps.messaging",   // Google Messages
            "com.samsung.android.messaging",       // Samsung Messages
            "com.android.mms",                     // AOSP / Xiaomi / many OEMs
            "com.android.messaging",
            "com.oneplus.mms",
            "com.motorola.messaging",
            "com.sonyericsson.conversations",
            "com.huawei.message",
            "com.textra",
        )
    }
}
