package il.antispam.app

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import androidx.core.content.ContextCompat
import il.antispam.engine.TextNormalizer
import il.antispam.engine.Verdict

/**
 * Both the SMS receiver and the notification listener feed messages here.
 * The same SMS usually arrives through both paths a moment apart, so we
 * remember recent verdicts and only classify + log each message once.
 */
object Intake {
    private data class Recent(val key: String, val time: Long, val entryId: Long, val verdict: Verdict)

    private val recent = ArrayDeque<Recent>()
    private const val TTL_MS = 3 * 60_000L
    private const val MIN_PREFIX = 12

    data class Result(val verdict: Verdict, val entryId: Long)

    @Synchronized
    fun process(ctx: Context, sender: String, body: String, fromNotification: Boolean): Result? {
        val repo = Repo.get(ctx)
        if (!repo.settings.value.enabled) return null

        val now = System.currentTimeMillis()
        while (recent.isNotEmpty() && now - recent.first().time > TTL_MS) recent.removeFirst()

        val key = TextNormalizer.compact(body).take(80)
        if (key.isEmpty()) return null
        val match = recent.lastOrNull { r ->
            r.key == key || (fromNotification && key.length >= MIN_PREFIX && r.key.length >= MIN_PREFIX &&
                (r.key.startsWith(key) || key.startsWith(r.key)))
        }
        if (match != null) return Result(match.verdict, match.entryId)

        val verdict = repo.classify(sender, body, Contacts.isContact(ctx, sender))
        repo.refreshFlood()
        val id = repo.addLog(sender, body, verdict)
        recent.addLast(Recent(key, now, id, verdict))
        return Result(verdict, id)
    }
}

object Contacts {
    /** Is this sender (a phone number, or a display name from a notification) a saved contact? */
    fun isContact(ctx: Context, sender: String): Boolean {
        if (sender.isBlank()) return false
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_CONTACTS) != PackageManager.PERMISSION_GRANTED) {
            return false
        }
        return try {
            if (TextNormalizer.isNumericSender(sender)) {
                val uri = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode(sender))
                ctx.contentResolver.query(uri, arrayOf(ContactsContract.PhoneLookup._ID), null, null, null)
                    ?.use { it.count > 0 } ?: false
            } else {
                ctx.contentResolver.query(
                    ContactsContract.Contacts.CONTENT_URI,
                    arrayOf(ContactsContract.Contacts._ID),
                    "${ContactsContract.Contacts.DISPLAY_NAME} = ?",
                    arrayOf(sender),
                    null,
                )?.use { it.count > 0 } ?: false
            }
        } catch (e: Exception) {
            false
        }
    }
}
