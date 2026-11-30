package il.antispam.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File

class SpamEngineTest {
    private lateinit var engine: SpamEngine
    private val config = EngineConfig()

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
}
