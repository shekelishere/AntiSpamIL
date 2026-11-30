package il.antispam.engine

import java.text.Normalizer

/**
 * Cleans SMS text so tricks like niqqud, invisible characters, final letters
 * and "ה.ל.ו.ו.א.ה"-style spacing don't hide spam words.
 */
object TextNormalizer {
    private val niqqud = Regex("[\u0591-\u05C7]")
    private val invisible = Regex("[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]")
    private val whitespace = Regex("\\s+")
    val urlRegex = Regex(
        "(?i)\\b((?:https?://|www\\.)\\S+|[a-z0-9-]{2,}(?:\\.[a-z0-9-]{2,})*\\.(?:com|co\\.il|gov\\.il|org\\.il|muni\\.il|ac\\.il|net\\.il|org|net|info|xyz|top|click|link|icu|shop|online|site|live|ly|me|gl|gd|io|cc|to|app|li|uz|id|at|in|ru|cn|vip|bet|win|gy|ee|de|fr|ws|su|pw|tk|ml|ga|cf|buzz|club|cfd|sbs|rest|monster|cyou|bond|lat|support|loan|mobi)(?:/\\S*)?)"
    )
    private val phoneRegex = Regex("(?:\\+?972[-\\s]?|0)(?:[23489]|5\\d|7\\d)[-\\s]?\\d{3}[-\\s]?\\d{4}")
    private val numberRegex = Regex("\\d+")

    private val finals = mapOf('ך' to 'כ', 'ם' to 'מ', 'ן' to 'נ', 'ף' to 'פ', 'ץ' to 'צ')

    /**
     * Fancy-font and full-width letters ("𝐇𝐚𝐥𝐯𝐚𝐚𝐡", "ｂｉｔ．ｌｙ") folded to plain
     * ones (Unicode NFKC). Spammers use them to slip past keyword filters.
     */
    fun fold(text: String): String = Normalizer.normalize(invisible.replace(text, ""), Normalizer.Form.NFKC)

    /** Lowercase, no niqqud, no invisible chars, fancy fonts folded, Hebrew final letters folded. */
    fun clean(text: String): String {
        var t = fold(text)
        t = niqqud.replace(t, "")
        t = t.lowercase()
        val sb = StringBuilder(t.length)
        for (c in t) sb.append(finals[c] ?: c)
        return whitespace.replace(sb.toString(), " ").trim()
    }

    /** Letters and digits only — defeats "ה ל ו ו א ה" or "הל.וו.אה" spacing tricks. */
    fun compact(text: String): String = clean(text).filter { it.isLetterOrDigit() }

    /** Text prepared for the model: URLs, phones and numbers become tokens. */
    fun forModel(text: String): String {
        var t = clean(text)
        t = urlRegex.replace(t, " zurlz ")
        t = phoneRegex.replace(t, " zphonez ")
        t = numberRegex.replace(t, " znumz ")
        return whitespace.replace(t, " ").trim()
    }

    fun findUrls(text: String): List<String> =
        urlRegex.findAll(fold(text)).map { it.value.lowercase() }.toList()

    /** "https://www.Leumi.co.il/x?y" -> "leumi.co.il" */
    fun hostOf(url: String): String =
        url.lowercase().removePrefix("https://").removePrefix("http://").removePrefix("www.")
            .substringBefore('/').substringBefore('?').substringBefore('#')
            .substringAfterLast('@').substringBefore(':').trimEnd('.', ',', '!', ')')

    /** True if [host] is [domain] itself or one of its subdomains (so "leumi.co.il.evil.xyz" is not). */
    fun hostIs(host: String, domain: String): Boolean = host == domain || host.endsWith(".$domain")

    fun findPhones(text: String): List<String> = phoneRegex.findAll(text).map { it.value }.toList()

    /** "+972 50-123-4567" -> "0501234567"; alphanumeric sender IDs -> lowercase. */
    fun normalizeSender(sender: String): String {
        val s = sender.trim()
        val digits = s.filter { it.isDigit() }
        val looksNumeric = s.isNotEmpty() && s.all { it.isDigit() || it in "+-() " }
        if (!looksNumeric) return s.lowercase()
        return when {
            digits.startsWith("972") && digits.length >= 11 -> "0" + digits.substring(3)
            else -> digits
        }
    }

    fun isNumericSender(sender: String): Boolean {
        val s = sender.trim()
        return s.isNotEmpty() && s.count { it.isDigit() } >= 5 && s.all { it.isDigit() || it in "+-() " }
    }

    /** True for numbers that are clearly not Israeli. */
    fun isInternational(sender: String): Boolean {
        val s = sender.trim()
        if (!isNumericSender(s)) return false
        val digits = s.filter { it.isDigit() }
        return (s.startsWith("+") || s.startsWith("00")) &&
            !digits.startsWith("972") && !digits.startsWith("00972")
    }
}
