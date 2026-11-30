package il.antispam.app

import android.content.Context
import il.antispam.engine.EngineConfig
import il.antispam.engine.NaiveBayes
import il.antispam.engine.Reason
import il.antispam.engine.SpamEngine
import il.antispam.engine.TextNormalizer
import il.antispam.engine.Verdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

data class Settings(
    val enabled: Boolean = true,
    val threshold: Double = 0.70,
    val trustContacts: Boolean = true,
    val blockInternational: Boolean = false,
    val showSilencedNotice: Boolean = true,
    val floodProtection: Boolean = true,
    val muteDuringFlood: Boolean = false,
    val blockedSenders: Set<String> = emptySet(),
    val allowedSenders: Set<String> = emptySet(),
    val blockedKeywords: Set<String> = emptySet(),
) {
    fun toEngineConfig() = EngineConfig(
        threshold = threshold,
        trustContacts = trustContacts,
        blockedSenders = blockedSenders,
        allowedSenders = allowedSenders,
        blockedKeywords = blockedKeywords,
        blockInternational = blockInternational,
        floodProtection = floodProtection,
    )
}

/** An SMS-bombing attack in progress. */
data class FloodState(val since: Long, val silenced: Int)

data class LogEntry(
    val id: Long,
    val time: Long,
    val sender: String,
    val body: String,
    val probability: Double,
    val isSpam: Boolean,
    val reasons: List<Reason>,
    val silenced: Boolean = false,
    /** What the user said: true = spam, false = not spam, null = no feedback. */
    val userLabel: Boolean? = null,
) {
    val effectiveSpam get() = userLabel ?: isSpam
}

/** Single place that owns the engine, settings, model file and message log. */
class Repo private constructor(private val ctx: Context) {
    private val prefs = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val modelFile = File(ctx.filesDir, "model.tsv")
    private val logFile = File(ctx.filesDir, "log.json")
    private val io = Executors.newSingleThreadExecutor()

    val engine = SpamEngine()

    private val _settings = MutableStateFlow(readSettings())
    val settings: StateFlow<Settings> = _settings

    private val _log = MutableStateFlow(readLog())
    val log: StateFlow<List<LogEntry>> = _log

    private val _modelInfo = MutableStateFlow(0 to 0)
    /** (spam examples, normal examples) the model has learned from. */
    val modelInfo: StateFlow<Pair<Int, Int>> = _modelInfo

    private val _flood = MutableStateFlow<FloodState?>(null)
    val flood: StateFlow<FloodState?> = _flood

    init {
        val loaded = modelFile.exists() && runCatching { engine.model.load(modelFile.readText()) }.getOrDefault(false)
        if (!loaded) trainFromSeed()
        refreshModelInfo()
    }

    // ---------- settings ----------

    fun updateSettings(change: (Settings) -> Settings) {
        val next = change(_settings.value)
        _settings.value = next
        prefs.edit()
            .putBoolean("enabled", next.enabled)
            .putFloat("threshold", next.threshold.toFloat())
            .putBoolean("trustContacts", next.trustContacts)
            .putBoolean("blockInternational", next.blockInternational)
            .putBoolean("showSilencedNotice", next.showSilencedNotice)
            .putBoolean("floodProtection", next.floodProtection)
            .putBoolean("muteDuringFlood", next.muteDuringFlood)
            .putStringSet("blockedSenders", HashSet(next.blockedSenders))
            .putStringSet("allowedSenders", HashSet(next.allowedSenders))
            .putStringSet("blockedKeywords", HashSet(next.blockedKeywords))
            .apply()
    }

    private fun readSettings() = Settings(
        enabled = prefs.getBoolean("enabled", true),
        threshold = prefs.getFloat("threshold", 0.70f).toDouble(),
        trustContacts = prefs.getBoolean("trustContacts", true),
        blockInternational = prefs.getBoolean("blockInternational", false),
        showSilencedNotice = prefs.getBoolean("showSilencedNotice", true),
        floodProtection = prefs.getBoolean("floodProtection", true),
        muteDuringFlood = prefs.getBoolean("muteDuringFlood", false),
        blockedSenders = prefs.getStringSet("blockedSenders", emptySet())?.toSet() ?: emptySet(),
        allowedSenders = prefs.getStringSet("allowedSenders", emptySet())?.toSet() ?: emptySet(),
        blockedKeywords = prefs.getStringSet("blockedKeywords", emptySet())?.toSet() ?: emptySet(),
    )

    fun blockSender(sender: String) = updateSettings { s ->
        val key = TextNormalizer.normalizeSender(sender)
        s.copy(blockedSenders = s.blockedSenders + key, allowedSenders = s.allowedSenders - key)
    }

    fun allowSender(sender: String) = updateSettings { s ->
        val key = TextNormalizer.normalizeSender(sender)
        s.copy(allowedSenders = s.allowedSenders + key, blockedSenders = s.blockedSenders - key)
    }

    // ---------- classification + log ----------

    fun classify(sender: String, body: String, isContact: Boolean, track: Boolean = true): Verdict =
        engine.classify(sender, body, isContact, _settings.value.toEngineConfig(), track = track)

    /** Re-read the bombing detector (it also ends on its own after a quiet period). */
    fun refreshFlood(): FloodState? {
        val g = engine.flood
        val state = if (g.isActive(System.currentTimeMillis())) FloodState(g.floodSince ?: 0L, g.silencedCount) else null
        _flood.value = state
        return state
    }

    fun stopFlood() {
        engine.flood.reset()
        refreshFlood()
    }

    /** Whether we switched on Do Not Disturb ourselves (so we know to switch it back off). */
    var weMuted: Boolean
        get() = prefs.getBoolean("weMuted", false)
        set(v) { prefs.edit().putBoolean("weMuted", v).apply() }

    fun addLog(sender: String, body: String, v: Verdict): Long {
        val now = System.currentTimeMillis()
        val entry = LogEntry(
            id = now * 1000 + (0..999).random(),
            time = now, sender = sender, body = body,
            probability = v.probability, isSpam = v.isSpam, reasons = v.reasons,
        )
        _log.update { (listOf(entry) + it).take(MAX_LOG) }
        saveLog()
        return entry.id
    }

    fun markSilenced(id: Long) {
        _log.update { list -> list.map { if (it.id == id) it.copy(silenced = true) else it } }
        saveLog()
    }

    fun clearLog() {
        _log.value = emptyList()
        saveLog()
    }

    /**
     * The user says this message is (or isn't) spam. Feedback counts double
     * compared to the seed examples, and flipping a label undoes the old lesson.
     */
    fun feedback(entry: LogEntry, isSpam: Boolean) {
        val previous = entry.userLabel
        if (previous == isSpam) return
        if (previous != null) engine.model.unlearn(entry.body, previous, FEEDBACK_WEIGHT)
        engine.model.learn(entry.body, isSpam, FEEDBACK_WEIGHT)
        _log.update { list -> list.map { if (it.id == entry.id) it.copy(userLabel = isSpam) else it } }
        saveLog()
        saveModel()
    }

    /** Teach the model from the Test screen. */
    fun teach(body: String, isSpam: Boolean) {
        engine.model.learn(body, isSpam, FEEDBACK_WEIGHT)
        saveModel()
    }

    fun resetModel() {
        engine.model.load("nb1\t0\t0\n")
        trainFromSeed()
        refreshModelInfo()
        _log.update { list -> list.map { it.copy(userLabel = null) } }
        saveLog()
    }

    fun silencedLast24h(): Int {
        val since = System.currentTimeMillis() - 24 * 3600_000L
        return _log.value.count { it.silenced && it.time >= since }
    }

    // ---------- persistence ----------

    private fun trainFromSeed() {
        val seed = ctx.assets.open("seed.tsv").bufferedReader().use { it.readText() }
        engine.trainFromTsv(seed)
        saveModel()
    }

    private fun refreshModelInfo() {
        _modelInfo.value = engine.model.spamDocs to engine.model.hamDocs
    }

    private fun saveModel() {
        refreshModelInfo()
        val data = engine.model.serialize()
        io.execute {
            val tmp = File(modelFile.path + ".tmp")
            tmp.writeText(data)
            tmp.renameTo(modelFile)
        }
    }

    private fun saveLog() {
        val snapshot = _log.value
        io.execute {
            val arr = JSONArray()
            for (e in snapshot) {
                arr.put(JSONObject().apply {
                    put("id", e.id); put("time", e.time); put("sender", e.sender); put("body", e.body)
                    put("p", e.probability); put("spam", e.isSpam); put("silenced", e.silenced)
                    put("reasons", JSONArray(e.reasons.map { it.name }))
                    if (e.userLabel != null) put("user", e.userLabel)
                })
            }
            val tmp = File(logFile.path + ".tmp")
            tmp.writeText(arr.toString())
            tmp.renameTo(logFile)
        }
    }

    private fun readLog(): List<LogEntry> = runCatching {
        if (!logFile.exists()) return emptyList()
        val arr = JSONArray(logFile.readText())
        (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            val r = o.optJSONArray("reasons") ?: JSONArray()
            LogEntry(
                id = o.getLong("id"), time = o.getLong("time"),
                sender = o.getString("sender"), body = o.getString("body"),
                probability = o.getDouble("p"), isSpam = o.getBoolean("spam"),
                reasons = (0 until r.length()).mapNotNull { k -> runCatching { Reason.valueOf(r.getString(k)) }.getOrNull() },
                silenced = o.optBoolean("silenced", false),
                userLabel = if (o.has("user")) o.getBoolean("user") else null,
            )
        }
    }.getOrDefault(emptyList())

    companion object {
        private const val MAX_LOG = 300
        private const val FEEDBACK_WEIGHT = 2

        @Volatile private var instance: Repo? = null

        fun get(context: Context): Repo = instance ?: synchronized(this) {
            instance ?: Repo(context.applicationContext).also { instance = it }
        }
    }
}
