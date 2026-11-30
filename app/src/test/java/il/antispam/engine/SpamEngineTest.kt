package il.antispam.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class SpamEngineTest {
    private lateinit var engine: SpamEngine
    // Flood detection is tested separately; here every message is judged on its own.
    private val config = EngineConfig(floodProtection = false)

    @Before
    fun setUp() {
        engine = SpamEngine()
        engine.trainFromTsv(File("src/main/assets/seed.tsv").readText())
    }

    @Test
    fun holdoutAccuracy() {
        val rows = File("src/test/resources/holdout.tsv").readLines()
            .filter { it.isNotBlank() && !it.startsWith("#") }
            .map { it.split('\t') }
        var correct = 0
        for (r in rows) {
            val v = engine.classify(r[1], r[3], r[2] == "1", config)
            if (v.isSpam == (r[0] == "spam")) correct++ else println("MISS ${r[0]}: ${r[3]} p=${v.probability}")
        }
        assertTrue("accuracy $correct/${rows.size}", correct >= rows.size - 2)
    }

    @Test
    fun verificationCodesAreNeverSpam() {
        assertFalse(engine.classify("Leumi", "קוד האימות שלך הוא 123456", false, config).isSpam)
        assertFalse(engine.classify("0501234567", "Your verification code is 998877", false, config).isSpam)
    }

    @Test
    fun spacedOutLettersAreCaught() {
        assertTrue(engine.classify("0521111111", "ה.ל.ו.ו.א.ה ללא בדיקת BDI", false, config).isSpam)
    }

    @Test
    fun listsOverrideEverything() {
        val cfg = config.copy(allowedSenders = setOf("+972 50-123-4567"), blockedKeywords = setOf("פיצה"))
        assertFalse(engine.classify("0501234567", "פרסומת: הלוואה bit.ly/x", false, cfg).isSpam)
        assertTrue(engine.classify("0529999999", "מבצע פ י צ ה משפחתית", false, cfg).isSpam)
    }

    @Test
    fun contactsAreTrusted() {
        val v = engine.classify("0501234567", "זכית! bit.ly/abc", true, config)
        assertEquals(Source.CONTACT, v.source)
    }

    @Test
    fun feedbackMovesTheModel() {
        val text = "סדנת יוגה חדשה בעיר, בואו לנסות שיעור ראשון"
        val before = engine.model.score(text)
        repeat(3) { engine.model.learn(text, true) }
        assertTrue(engine.model.score(text) > before)
    }

    @Test
    fun modelSurvivesSaveAndLoad() {
        val copy = NaiveBayes()
        assertTrue(copy.load(engine.model.serialize()))
        val t = "פרסומת: הלוואה מהירה"
        assertEquals(engine.model.score(t), copy.score(t), 1e-9)
    }

    // ---------- SMS bombing ----------

    private val codes = listOf(
        "Wolt" to "Your Wolt verification code is 4821",
        "Bolt" to "<#> 551209 is your Bolt code",
        "Gett" to "קוד האימות שלך ל-Gett הוא 7714",
        "Shufersal" to "קוד הכניסה שלך: 902211",
        "Leumi" to "קוד חד פעמי: 118274",
    )

    @Test
    fun burstOfCodesFromDifferentServicesIsAFlood() {
        val cfg = EngineConfig()
        val t0 = 1_000_000L
        val verdicts = codes.mapIndexed { i, (s, b) -> engine.classify(s, b, false, cfg, now = t0 + i * 10_000L) }
        assertFalse("first code is normal", verdicts[0].isSpam)
        assertFalse("second code is normal", verdicts[1].isSpam)
        assertTrue("third code starts the flood", verdicts[2].isSpam)
        assertEquals(Source.FLOOD, verdicts[4].source)
        assertTrue(verdicts.drop(2).all { it.isSpam })
    }

    @Test
    fun retryingOneLoginIsNotAFlood() {
        val cfg = EngineConfig()
        val t0 = 1_000_000L
        val v = (0 until 4).map { engine.classify("Leumi", "קוד האימות שלך הוא 66120$it", false, cfg, now = t0 + it * 20_000L) }
        assertTrue(v.none { it.isSpam })
    }

    @Test
    fun contactsGetThroughDuringAFlood() {
        val cfg = EngineConfig()
        val t0 = 1_000_000L
        codes.forEachIndexed { i, (s, b) -> engine.classify(s, b, false, cfg, now = t0 + i * 5_000L) }
        assertTrue(engine.flood.isActive(t0 + 30_000L))
        assertFalse(engine.classify("0501234567", "איפה אתה?", true, cfg, now = t0 + 31_000L).isSpam)
    }

    @Test
    fun floodEndsAfterQuietPeriod() {
        val cfg = EngineConfig()
        val t0 = 1_000_000L
        codes.forEachIndexed { i, (s, b) -> engine.classify(s, b, false, cfg, now = t0 + i * 5_000L) }
        assertTrue(engine.flood.isActive(t0 + 60_000L))
        assertFalse(engine.flood.isActive(t0 + 20 * 60_000L))
        val later = engine.classify("0521112233", "מגיע עוד 5 דקות", false, cfg, now = t0 + 20 * 60_000L)
        assertFalse(later.isSpam)
    }

    @Test
    fun testScreenChecksDoNotTriggerFlood() {
        val cfg = EngineConfig()
        repeat(10) { engine.classify("Bolt", "Your code is 12345$it", false, cfg, now = 1_000_000L + it, track = false) }
        assertFalse(engine.flood.isActive(1_000_100L))
    }
}
