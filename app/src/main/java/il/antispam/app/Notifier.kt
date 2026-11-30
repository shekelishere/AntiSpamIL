package il.antispam.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import il.antispam.R

/** One silent, low-priority notice that summarises what was silenced. */
object Notifier {
    private const val CHANNEL = "silenced"
    private const val NOTICE_ID = 1001

    @SuppressLint("MissingPermission")
    fun showSilenced(ctx: Context, entryId: Long, sender: String, body: String) {
        val repo = Repo.get(ctx)
        if (!repo.settings.value.showSilencedNotice) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, ctx.getString(R.string.channel_silenced), NotificationManager.IMPORTANCE_MIN)
        )

        val open = PendingIntent.getActivity(
            ctx, 0,
            Intent(ctx, MainActivity::class.java).putExtra(MainActivity.EXTRA_TAB, 1)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        // One tap fixes a mistake: teaches the model and always lets this sender through.
        val notSpam = PendingIntent.getBroadcast(
            ctx, 2,
            Intent(ctx, NoticeActionReceiver::class.java)
                .setAction(NoticeActionReceiver.ACTION_NOT_SPAM)
                .putExtra(NoticeActionReceiver.EXTRA_ENTRY_ID, entryId),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val count = repo.silencedLast24h().coerceAtLeast(1)
        val notice = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(ctx.resources.getQuantityString(R.plurals.notice_title, count, count))
            .setContentText("$sender: ${body.take(80)}")
            .setContentIntent(open)
            .addAction(0, ctx.getString(R.string.notice_action_not_spam), notSpam)
            .setAutoCancel(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .build()
        try {
            NotificationManagerCompat.from(ctx).notify(NOTICE_ID, notice)
        } catch (e: SecurityException) {
        }
    }

    /** One continuously-updated notice while an SMS-bombing attack is being blocked. */
    @SuppressLint("MissingPermission")
    fun showFlood(ctx: Context, silenced: Int) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(FLOOD_CHANNEL, ctx.getString(R.string.channel_flood), NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            ctx, 1,
            Intent(ctx, MainActivity::class.java).putExtra(MainActivity.EXTRA_TAB, 0)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notice = NotificationCompat.Builder(ctx, FLOOD_CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(ctx.getString(R.string.flood_active_title))
            .setContentText(ctx.resources.getQuantityString(R.plurals.flood_notice_text, silenced, silenced))
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .build()
        try {
            NotificationManagerCompat.from(ctx).notify(FLOOD_ID, notice)
        } catch (e: SecurityException) {
        }
    }

    fun clearSilenced(ctx: Context) {
        NotificationManagerCompat.from(ctx).cancel(NOTICE_ID)
    }

    fun clearFlood(ctx: Context) {
        NotificationManagerCompat.from(ctx).cancel(FLOOD_ID)
    }

    private const val FLOOD_CHANNEL = "flood"
    private const val FLOOD_ID = 1002
}
