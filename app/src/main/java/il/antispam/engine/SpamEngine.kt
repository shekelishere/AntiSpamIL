package il.antispam.engine

import kotlin.math.exp

data class EngineConfig(
    /** Probability above which a message counts as spam. Lower = stricter. */
    val threshold: Double = 0.70,
    val trustContacts: Boolean = true,
    val blockedSenders: Set<String> = emptySet(),
    val allowedSenders: Set<String> = emptySet(),
    val blockedKeywords: Set<String> = emptySet(),
    val blockInternational: Boolean = false,
    /** Silence bursts of messages/codes from unknown senders (SMS bombing). */
    val floodProtection: Boolean = true,
)

enum class Source { ALLOW_LIST, BLOCK_LIST, CONTACT, FLOOD, ENGINE }

data class Verdict(
    val isSpam: Boolean,
    val probability: Double,
    val reasons: List<Reason>,
    val ruleScore: Double,
    val modelScore: Double,
    val source: Source,
)

/** Combines the user's lists, the Israeli rules and the learned model into one verdict. */
class SpamEngine(
    val model: NaiveBayes = NaiveBayes(),
    val flood: FloodGuard = FloodGuard(),
) {

    /**
     * @param track false for "what if" checks (the Test screen) so they don't
     *   count towards SMS-bombing detection.
     */
    fun classify(
        sender: String,
        body: String,
        senderIsContact: Boolean,
        config: EngineConfig,
        now: Long = System.currentTimeMillis(),
        track: Boolean = true,
    ): Verdict {
        val s = TextNormalizer.normalizeSender(sender)

        if (config.allowedSenders.any { TextNormalizer.normalizeSender(it) == s }) {
            return Verdict(false, 0.0, listOf(Reason.ALLOWED_SENDER), 0.0, 0.0, Source.ALLOW_LIST)
        }
        if (config.blockedSenders.any { TextNormalizer.normalizeSender(it) == s }) {
            return Verdict(true, 1.0, listOf(Reason.BLOCKED_SENDER), 0.0, 0.0, Source.BLOCK_LIST)
        }
        val compact = TextNormalizer.compact(body)
        if (config.blockedKeywords.any { k -> TextNormalizer.compact(k).let { it.isNotEmpty() && compact.contains(it) } }) {
            return Verdict(true, 1.0, listOf(Reason.BLOCKED_KEYWORD), 0.0, 0.0, Source.BLOCK_LIST)
        }
        if (config.blockInternational && TextNormalizer.isInternational(sender)) {
            return Verdict(true, 1.0, listOf(Reason.INTERNATIONAL_SENDER), 0.0, 0.0, Source.BLOCK_LIST)
        }
        if (senderIsContact && config.trustContacts) {
            return Verdict(false, 0.0, listOf(Reason.CONTACT), 0.0, 0.0, Source.CONTACT)
        }

        val hits = Rules.evaluate(sender, body, senderIsContact)
        if (config.floodProtection && track && flood.record(now, sender, body)) {
            val reasons = listOf(Reason.FLOOD) + hits.filter { it.weight > 0 }.map { it.reason }
            return Verdict(true, 1.0, reasons, 0.0, 0.0, Source.FLOOD)
        }
        val ruleScore = hits.sumOf { it.weight }
        val modelScore = model.score(body)

        val total = BIAS + ruleScore + MODEL_WEIGHT * modelScore
        val p = 1.0 / (1.0 + exp(-total))

        val reasons = hits.sortedByDescending { kotlin.math.abs(it.weight) }.map { it.reason }.toMutableList()
        if (modelScore >= 1.0) reasons += Reason.MODEL_SPAM
        if (modelScore <= -1.0) reasons += Reason.MODEL_HAM

        return Verdict(p >= config.threshold, p, reasons, ruleScore, modelScore, Source.ENGINE)
    }

    /** Train from a TSV of "spam|ham<TAB>text" lines (the bundled seed set). */
    fun trainFromTsv(tsv: String): Int {
        var n = 0
        for (line in tsv.lineSequence()) {
            if (line.isBlank() || line.startsWith("#")) continue
            val tab = line.indexOf('\t')
            if (tab <= 0) continue
            val label = line.substring(0, tab).trim()
            val text = line.substring(tab + 1).replace("\\n", "\n")
            when (label) {
                "spam" -> { model.learn(text, true); n++ }
                "ham" -> { model.learn(text, false); n++ }
            }
        }
        return n
    }

    companion object {
        const val BIAS = -2.0
        const val MODEL_WEIGHT = 0.7
    }
}
