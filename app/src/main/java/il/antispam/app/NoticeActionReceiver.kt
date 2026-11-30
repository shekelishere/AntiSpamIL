package il.antispam.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.widget.Toast
import il.antispam.R

/** Handles the "Not spam" button on the silenced-message notice. */
class NoticeActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_NOT_SPAM) return
        val id = intent.getLongExtra(EXTRA_ENTRY_ID, -1L)
        val repo = Repo.get(context)
        val entry = repo.log.value.firstOrNull { it.id == id } ?: return
        repo.feedback(entry, isSpam = false)
        repo.allowSender(entry.sender)
        Notifier.clearSilenced(context)
        Toast.makeText(context, context.getString(R.string.notice_marked_not_spam, entry.sender), Toast.LENGTH_LONG).show()
    }

    companion object {
        const val ACTION_NOT_SPAM = "il.antispam.action.NOT_SPAM"
        const val EXTRA_ENTRY_ID = "entryId"
    }
}
