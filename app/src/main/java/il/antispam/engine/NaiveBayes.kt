package il.antispam.engine

import kotlin.math.ln
import kotlin.math.sqrt

/**
 * Small on-device spam model: Naive Bayes over word tokens and character
 * 3/4-grams. Character n-grams matter for Hebrew, where prefixes
 * (ו/ה/ל/ב/מ/ש) glue onto words. Learns incrementally from user feedback.
 */
class NaiveBayes {
    private val counts = HashMap<String, IntArray>()   // feature -> [spamDocs, hamDocs]
    private val docs = IntArray(2)                       // [spam, ham]

    val spamDocs get() = docs[SPAM]
    val hamDocs get() = docs[HAM]
    val vocabularySize get() = counts.size

    @Synchronized
    fun learn(text: String, isSpam: Boolean, weight: Int = 1) {
        val c = if (isSpam) SPAM else HAM
        docs[c] += weight
        for (f in features(text)) counts.getOrPut(f) { IntArray(2) }[c] += weight
        if (counts.size > MAX_VOCAB) prune()
    }

    /** Undo a previous learn() — used when the user flips a label. */
    @Synchronized
    fun unlearn(text: String, isSpam: Boolean, weight: Int = 1) {
        val c = if (isSpam) SPAM else HAM
        if (docs[c] == 0) return
        docs[c] = (docs[c] - weight).coerceAtLeast(0)
        for (f in features(text)) {
            val arr = counts[f] ?: continue
            arr[c] = (arr[c] - weight).coerceAtLeast(0)
            if (arr[0] == 0 && arr[1] == 0) counts.remove(f)
        }
    }

    /**
     * Log-odds that the text is spam, roughly in [-6, 6]. 0 = no opinion.
     * Uses document-frequency (Bernoulli-style) evidence, averaged and scaled
     * by sqrt(n) so long messages don't explode the score.
     */
    @Synchronized
    fun score(text: String): Double {
        if (docs[SPAM] == 0 || docs[HAM] == 0) return 0.0
        val feats = features(text)
        var sum = 0.0
        var n = 0
        for (f in feats) {
            val arr = counts[f] ?: continue
            if (arr[0] + arr[1] < 2) continue        // too rare to trust
            val pSpam = (arr[SPAM] + ALPHA) / (docs[SPAM] + 2 * ALPHA)
            val pHam = (arr[HAM] + ALPHA) / (docs[HAM] + 2 * ALPHA)
            sum += ln(pSpam / pHam)
            n++
        }
        if (n == 0) return 0.0
        val evidence = (sum / n) * sqrt(n.toDouble())
        return evidence.coerceIn(-6.0, 6.0)
    }

    @Synchronized
    fun serialize(): String = buildString {
        append("nb1\t").append(docs[SPAM]).append('\t').append(docs[HAM]).append('\n')
        for ((f, arr) in counts) {
            if (f.contains('\t') || f.contains('\n')) continue
            append(f).append('\t').append(arr[SPAM]).append('\t').append(arr[HAM]).append('\n')
        }
    }

    @Synchronized
    fun load(data: String): Boolean {
        val lines = data.lineSequence().iterator()
        if (!lines.hasNext()) return false
        val head = lines.next().split('\t')
        if (head.size != 3 || head[0] != "nb1") return false
        counts.clear()
        docs[SPAM] = head[1].toIntOrNull() ?: 0
        docs[HAM] = head[2].toIntOrNull() ?: 0
        for (line in lines) {
            val p = line.split('\t')
            if (p.size != 3) continue
            counts[p[0]] = intArrayOf(p[1].toIntOrNull() ?: 0, p[2].toIntOrNull() ?: 0)
        }
        return true
    }

    private fun prune() {
        val it = counts.entries.iterator()
        while (it.hasNext()) {
            val v = it.next().value
            if (v[0] + v[1] <= 1) it.remove()
        }
    }

    companion object {
        private const val SPAM = 0
        private const val HAM = 1
        private const val ALPHA = 0.5
        private const val MAX_VOCAB = 60_000
        private val PLACEHOLDERS = setOf("zurlz", "zphonez", "znumz")

        fun features(text: String): Set<String> {
            val t = TextNormalizer.forModel(text)
            val out = HashSet<String>()
            val words = t.split(' ').map { w -> w.filter { it.isLetterOrDigit() } }.filter { it.isNotEmpty() }
            for ((i, w) in words.withIndex()) {
                if (w.length >= 2) out += "w:$w"
                if (i > 0) out += "b:${words[i - 1]}_$w"
                val padded = "^$w$"
                if (w.length >= 3 && w !in PLACEHOLDERS) {
                    for (n in 3..4) {
                        if (padded.length < n) continue
                        for (k in 0..padded.length - n) out += "c:" + padded.substring(k, k + n)
                    }
                }
            }
            return out
        }
    }
}
