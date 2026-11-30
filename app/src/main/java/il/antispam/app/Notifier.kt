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
    fun showSilenced(ctx: Context, sender: String, body: String) {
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
        val count = repo.silencedLast24h().coerceAtLeast(1)
        val notice = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(ctx.resources.getQuantityString(R.plurals.notice_title, count, count))
            .setContentText("$sender: ${body.take(80)}")
            .setContentIntent(open)
            .setAutoCancel(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .build()
        try {
            NotificationManagerCompat.from(ctx).notify(NOTICE_ID, notice)
        } catch (e: SecurityException) {
        }
    }
}
