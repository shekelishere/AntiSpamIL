package il.antispam.engine

/**
 * Detects SMS bombing: someone types your number into dozens of sites, so you
 * get a burst of verification codes and messages within a couple of minutes.
 *
 * Flood mode starts when, inside [windowMs], unknown senders send at least
 * [messageThreshold] messages, or at least [codeThreshold] verification codes.
 * It ends after [cooldownMs] with no further messages from unknown senders.
 * Contacts and allowed senders never count and are never silenced.
 */
class FloodGuard(
    var messageThreshold: Int = 6,
    var codeThreshold: Int = 3,
    var windowMs: Long = 2 * 60_000L,
    var cooldownMs: Long = 5 * 60_000L,
) {
    private data class Hit(val time: Long, val isCode: Boolean, val sender: String)

    private val recent = ArrayDeque<Hit>()

    /** When the current attack started, or null if there is none. */
    var floodSince: Long? = null
        private set
    var lastFloodMessage: Long = 0
        private set
    /** Messages silenced during the current attack. */
    var silencedCount: Int = 0
        private set

    /** Record a message from an unknown sender. Returns true if it is part of a flood. */
    @Synchronized
    fun record(now: Long, sender: String, body: String): Boolean {
        expire(now)
        recent.addLast(Hit(now, Rules.looksLikeCode(body), TextNormalizer.normalizeSender(sender)))
        while (recent.isNotEmpty() && now - recent.first().time > windowMs) recent.removeFirst()

        val codes = recent.count { it.isCode }
        val codeSenders = recent.filter { it.isCode }.map { it.sender }.distinct().size
        // Codes from 2+ different services in a burst is the bombing signature;
        // several codes from one service is usually just you retrying a login.
        val burst = recent.size >= messageThreshold || (codes >= codeThreshold && codeSenders >= 2)

        if (floodSince == null && burst) {
            floodSince = now
            silencedCount = 0
        }
        if (floodSince != null) {
            lastFloodMessage = now
            silencedCount++
            return true
        }
        return false
    }

    @Synchronized
    fun isActive(now: Long): Boolean {
        expire(now)
        return floodSince != null
    }

    @Synchronized
    fun reset() {
        recent.clear()
        floodSince = null
        silencedCount = 0
    }

    private fun expire(now: Long) {
        if (floodSince != null && now - lastFloodMessage > cooldownMs) {
            floodSince = null
            silencedCount = 0
            recent.clear()
        }
    }
}
