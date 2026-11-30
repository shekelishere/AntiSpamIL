@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)

package il.antispam.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings as AndroidSettings
import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import il.antispam.R
import il.antispam.engine.Verdict

// ---------------------------------------------------------------- Home

@Composable
fun HomeScreen(repo: Repo, modifier: Modifier) {
    val ctx = LocalContext.current
    val settings by repo.settings.collectAsState()
    val log by repo.log.collectAsState()
    val modelInfo by repo.modelInfo.collectAsState()
    val flood by repo.flood.collectAsState()

    // The shield ends on its own after a quiet period; re-check while it's on screen.
    LaunchedEffect(flood != null) {
        while (flood != null) {
            delay(30_000)
            repo.refreshFlood()
        }
    }

    var refresh by remember { mutableIntStateOf(0) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refresh++ }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { refresh++ }

    // Reading `refresh` makes these re-check whenever we come back to the screen.
    val smsOk = refresh >= 0 && granted(ctx, Manifest.permission.RECEIVE_SMS)
    val contactsOk = refresh >= 0 && granted(ctx, Manifest.permission.READ_CONTACTS)
    val notifOk = refresh >= 0 && (Build.VERSION.SDK_INT < 33 || granted(ctx, Manifest.permission.POST_NOTIFICATIONS))
    val listenerOk = refresh >= 0 && NotificationManagerCompat.getEnabledListenerPackages(ctx).contains(ctx.packageName)

    fun askPermissions() {
        val perms = mutableListOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_CONTACTS)
        if (Build.VERSION.SDK_INT >= 33) perms += Manifest.permission.POST_NOTIFICATIONS
        permLauncher.launch(perms.toTypedArray())
    }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        flood?.let { f ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.error)) {
                Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.onError)
                        Spacer(Modifier.width(10.dp))
                        Text(
                            stringResource(R.string.flood_active_title),
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onError,
                        )
                    }
                    Text(
                        stringResource(
                            R.string.flood_card_desc, f.silenced,
                            DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(f.since)),
                        ),
                        color = MaterialTheme.colorScheme.onError,
                    )
                    OutlinedButton(onClick = {
                        repo.stopFlood()
                        SpamNotificationListener.endFloodNow()
                    }) { Text(stringResource(R.string.flood_stop), color = MaterialTheme.colorScheme.onError) }
                }
            }
        }

        val active = settings.enabled && smsOk && listenerOk
        Card(
            colors = CardDefaults.cardColors(
                containerColor = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
            ),
        ) {
            Row(Modifier.fillMaxWidth().padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    if (active) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                    contentDescription = null, modifier = Modifier.size(40.dp),
                )
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        stringResource(if (settings.enabled) R.string.protection_on else R.string.protection_off),
                        style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                    )
                    Text(stringResource(R.string.how_it_works), style = MaterialTheme.typography.bodyMedium)
                }
                Switch(checked = settings.enabled, onCheckedChange = { on -> repo.updateSettings { it.copy(enabled = on) } })
            }
        }

        if (!(smsOk && contactsOk && notifOk && listenerOk)) {
            SectionCard(stringResource(R.string.setup_title)) {
                SetupRow(stringResource(R.string.perm_sms), stringResource(R.string.perm_sms_desc), smsOk) { askPermissions() }
                SetupRow(stringResource(R.string.perm_contacts), stringResource(R.string.perm_contacts_desc), contactsOk) { askPermissions() }
                SetupRow(stringResource(R.string.perm_notif), stringResource(R.string.perm_notif_desc), notifOk) { askPermissions() }
                SetupRow(stringResource(R.string.perm_listener), stringResource(R.string.perm_listener_desc), listenerOk) {
                    ctx.startActivity(Intent(AndroidSettings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                }
                Text(stringResource(R.string.restricted_hint), style = MaterialTheme.typography.bodySmall)
                TextButton(onClick = {
                    ctx.startActivity(
                        Intent(AndroidSettings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null)),
                    )
                }) { Text(stringResource(R.string.app_info)) }
            }
        }

        SectionCard(stringResource(R.string.stats_title)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                Stat(log.size, stringResource(R.string.stats_checked))
                Stat(log.count { it.effectiveSpam }, stringResource(R.string.stats_spam))
                Stat(log.count { it.silenced }, stringResource(R.string.stats_silenced))
            }
        }

        SectionCard(stringResource(R.string.flood_title)) {
            ToggleRow(stringResource(R.string.opt_flood), settings.floodProtection) { on ->
                repo.updateSettings { it.copy(floodProtection = on) }
                if (!on) { repo.stopFlood(); SpamNotificationListener.endFloodNow() }
            }
            Text(stringResource(R.string.opt_flood_desc), style = MaterialTheme.typography.bodySmall)
            if (settings.floodProtection) {
                ToggleRow(stringResource(R.string.opt_flood_mute), settings.muteDuringFlood) { on ->
                    repo.updateSettings { it.copy(muteDuringFlood = on) }
                }
                Text(stringResource(R.string.opt_flood_mute_desc), style = MaterialTheme.typography.bodySmall)
            }
        }

        SectionCard(stringResource(R.string.sensitivity)) {
            // Slider 0..1 maps to threshold 0.90 (relaxed) .. 0.50 (strict).
            var slider by remember(settings.threshold) { mutableFloatStateOf(((0.90 - settings.threshold) / 0.40).toFloat()) }
            Slider(
                value = slider,
                onValueChange = { slider = it },
                onValueChangeFinished = { repo.updateSettings { s -> s.copy(threshold = 0.90 - 0.40 * slider) } },
                steps = 3,
            )
            Text(
                stringResource(
                    when {
                        slider < 0.34f -> R.string.sens_relaxed
                        slider < 0.67f -> R.string.sens_balanced
                        else -> R.string.sens_strict
                    },
                ),
                fontWeight = FontWeight.Bold,
            )
            Text(stringResource(R.string.sensitivity_desc), style = MaterialTheme.typography.bodySmall)
        }

        SectionCard(stringResource(R.string.options_title)) {
            ToggleRow(stringResource(R.string.opt_trust_contacts), settings.trustContacts) { on ->
                repo.updateSettings { it.copy(trustContacts = on) }
            }
            ToggleRow(stringResource(R.string.opt_block_intl), settings.blockInternational) { on ->
                repo.updateSettings { it.copy(blockInternational = on) }
            }
            ToggleRow(stringResource(R.string.opt_notice), settings.showSilencedNotice) { on ->
                repo.updateSettings { it.copy(showSilencedNotice = on) }
            }
        }

        SectionCard(stringResource(R.string.model_title)) {
            Text(stringResource(R.string.model_info, modelInfo.first, modelInfo.second))
            var confirm by remember { mutableStateOf(false) }
            if (!confirm) {
                OutlinedButton(onClick = { confirm = true }) { Text(stringResource(R.string.model_reset)) }
            } else {
                Text(stringResource(R.string.model_reset_confirm), style = MaterialTheme.typography.bodySmall)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { repo.resetModel(); confirm = false }) { Text(stringResource(R.string.model_reset)) }
                    TextButton(onClick = { confirm = false }) { Text(stringResource(R.string.cancel)) }
                }
            }
        }
    }
}

private fun granted(ctx: Context, perm: String) =
    ContextCompat.checkSelfPermission(ctx, perm) == PackageManager.PERMISSION_GRANTED

@Composable
private fun SectionCard(title: String, content: @Composable () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            content()
        }
    }
}

@Composable
private fun SetupRow(title: String, desc: String, done: Boolean, onFix: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(desc, style = MaterialTheme.typography.bodySmall)
        }
        Spacer(Modifier.width(8.dp))
        if (done) {
            Icon(Icons.Filled.CheckCircle, contentDescription = stringResource(R.string.granted), tint = MaterialTheme.colorScheme.primary)
        } else {
            FilledTonalButton(onClick = onFix) { Text(stringResource(R.string.grant)) }
        }
    }
}

@Composable
private fun ToggleRow(title: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(title, Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun Stat(value: Int, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value.toString(), style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text(label, style = MaterialTheme.typography.bodySmall)
    }
}

// ---------------------------------------------------------------- Log

@Composable
fun LogScreen(repo: Repo, modifier: Modifier) {
    val log by repo.log.collectAsState()
    var spamOnly by rememberSaveable { mutableStateOf(true) }
    val shown = if (spamOnly) log.filter { it.effectiveSpam } else log

    Column(modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(selected = spamOnly, onClick = { spamOnly = true }, label = { Text(stringResource(R.string.log_filter_spam)) })
            FilterChip(selected = !spamOnly, onClick = { spamOnly = false }, label = { Text(stringResource(R.string.log_filter_all)) })
            Spacer(Modifier.weight(1f))
            if (log.isNotEmpty()) TextButton(onClick = { repo.clearLog() }) { Text(stringResource(R.string.log_clear)) }
        }
        if (shown.isEmpty()) {
            Text(stringResource(R.string.log_empty), Modifier.padding(24.dp), style = MaterialTheme.typography.bodyLarge)
        }
        LazyColumn(
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(shown, key = { it.id }) { entry -> LogCard(repo, entry) }
        }
    }
}

@Composable
private fun LogCard(repo: Repo, e: LogEntry) {
    val spam = e.effectiveSpam
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (spam) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceVariant,
        ),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(e.sender, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    DateUtils.getRelativeTimeSpanString(e.time).toString(),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Text(e.body, maxLines = 4, overflow = TextOverflow.Ellipsis)
            Text(
                buildString {
                    append(stringResource(R.string.spam_chance, (e.probability * 100).toInt()))
                    if (e.silenced) append(" · ").append(stringResource(R.string.tag_silenced))
                    e.userLabel?.let {
                        append(" · ").append(stringResource(if (it) R.string.you_marked_spam else R.string.you_marked_ham))
                    }
                },
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
            )
            if (e.reasons.isNotEmpty()) {
                Text(
                    e.reasons.take(5).map { stringResource(reasonLabel(it)) }.joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            HorizontalDivider()
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (spam) {
                    TextButton(onClick = { repo.feedback(e, false) }) { Text(stringResource(R.string.label_not_spam)) }
                    TextButton(onClick = { repo.feedback(e, false); repo.allowSender(e.sender) }) { Text(stringResource(R.string.allow_sender)) }
                } else {
                    TextButton(onClick = { repo.feedback(e, true) }) { Text(stringResource(R.string.label_spam)) }
                    TextButton(onClick = { repo.feedback(e, true); repo.blockSender(e.sender) }) { Text(stringResource(R.string.block_sender)) }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Lists

@Composable
fun ListsScreen(repo: Repo, modifier: Modifier) {
    val s by repo.settings.collectAsState()
    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        EditableList(
            stringResource(R.string.lists_blocked_senders), stringResource(R.string.lists_sender_hint), s.blockedSenders,
            onAdd = { repo.blockSender(it) },
            onRemove = { v -> repo.updateSettings { it.copy(blockedSenders = it.blockedSenders - v) } },
        )
        EditableList(
            stringResource(R.string.lists_allowed_senders), stringResource(R.string.lists_sender_hint), s.allowedSenders,
            onAdd = { repo.allowSender(it) },
            onRemove = { v -> repo.updateSettings { it.copy(allowedSenders = it.allowedSenders - v) } },
        )
        EditableList(
            stringResource(R.string.lists_blocked_keywords), stringResource(R.string.lists_keyword_hint), s.blockedKeywords,
            onAdd = { v -> repo.updateSettings { it.copy(blockedKeywords = it.blockedKeywords + v.trim()) } },
            onRemove = { v -> repo.updateSettings { it.copy(blockedKeywords = it.blockedKeywords - v) } },
        )
    }
}

@Composable
private fun EditableList(title: String, hint: String, items: Set<String>, onAdd: (String) -> Unit, onRemove: (String) -> Unit) {
    SectionCard(title) {
        var text by rememberSaveable { mutableStateOf("") }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = text, onValueChange = { text = it },
                label = { Text(hint) }, singleLine = true, modifier = Modifier.weight(1f),
            )
            IconButton(onClick = {
                if (text.isNotBlank()) { onAdd(text.trim()); text = "" }
            }) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add)) }
        }
        if (items.isEmpty()) {
            Text(stringResource(R.string.lists_empty), style = MaterialTheme.typography.bodySmall)
        } else {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items.sorted().forEach { v ->
                    SuggestionChip(
                        onClick = { onRemove(v) },
                        label = { Text(v) },
                        icon = { Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.remove), Modifier.size(16.dp)) },
                    )
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Test

@Composable
fun TestScreen(repo: Repo, modifier: Modifier) {
    var sender by rememberSaveable { mutableStateOf("0521234567") }
    var body by rememberSaveable { mutableStateOf("") }
    var verdict by remember { mutableStateOf<Verdict?>(null) }
    var taught by remember { mutableStateOf(false) }

    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(stringResource(R.string.test_title), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        OutlinedTextField(sender, { sender = it }, label = { Text(stringResource(R.string.test_sender)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(body, { body = it; verdict = null }, label = { Text(stringResource(R.string.test_body)) }, minLines = 4, modifier = Modifier.fillMaxWidth())
        Button(
            onClick = { verdict = repo.classify(sender, body, isContact = false, track = false); taught = false },
            enabled = body.isNotBlank(),
        ) { Text(stringResource(R.string.test_check)) }

        verdict?.let { v ->
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (v.isSpam) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                ),
            ) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        stringResource(if (v.isSpam) R.string.verdict_spam else R.string.verdict_ham) +
                            "  ·  " + stringResource(R.string.spam_chance, (v.probability * 100).toInt()),
                        style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold,
                    )
                    v.reasons.forEach { Text("• " + stringResource(reasonLabel(it))) }
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { repo.teach(body, true); taught = true }) { Text(stringResource(R.string.teach_spam)) }
                        OutlinedButton(onClick = { repo.teach(body, false); taught = true }) { Text(stringResource(R.string.teach_ham)) }
                    }
                    if (taught) Text(stringResource(R.string.taught), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}
