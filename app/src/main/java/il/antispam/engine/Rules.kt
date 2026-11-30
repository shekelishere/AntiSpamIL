package il.antispam.engine

/** Why a message was judged the way it was. The app maps each one to a Hebrew/English label. */
enum class Reason {
    AD_LABEL,            // starts with "פרסומת" (legally required marker on ad SMS in Israel)
    REMOVAL_TEXT,        // "להסרה", "הסר", "stop", "unsubscribe"
    SHORT_LINK,          // bit.ly, tinyurl, cutt.ly...
    SUSPICIOUS_DOMAIN,   // .xyz, .top, .click...
    HAS_LINK,
    LINK_FROM_STRANGER,
    WHATSAPP_GROUP,
    LOAN,
    JOB_SCAM,            // "work from home, earn X per day"
    GAMBLING,
    INVESTMENT,
    PARCEL_SCAM,
    PRIZE,
    PHISHING,
    URGENCY,
    OBFUSCATED,          // "ה.ל.ו.ו.א.ה", mixed Latin/Hebrew look-alikes
    UNKNOWN_SENDER,
    INTERNATIONAL_SENDER,
    VERIFICATION_CODE,   // looks like an OTP — strongly not spam
    CONVERSATIONAL,      // short personal message from a number, no links
    MODEL_SPAM,
    MODEL_HAM,
    BLOCKED_SENDER,
    BLOCKED_KEYWORD,
    ALLOWED_SENDER,
    CONTACT,
    FLOOD,               // part of an SMS-bombing burst
}

data class RuleHit(val reason: Reason, val weight: Double)

/** Hand-written rules tuned for Israeli SMS spam. Positive weight = spammy. */
object Rules {
    private val shorteners = listOf(
        "bit.ly", "tinyurl", "cutt.ly", "rb.gy", "t.ly", "is.gd", "tiny.cc", "shorturl.at",
        "did.li", "ej.uz", "s.id", "ow.ly", "rebrand.ly", "goo.gl", "t.co/", "short.gy",
        "lnk.to", "linktr.ee", "qrco.de", "u.to", "v.gd", "clck.ru", "2ly.link", "urlz.fr",
    )
    private val israeliTlds = listOf(".co.il", ".gov.il", ".org.il", ".ac.il", ".muni.il", ".net.il", ".k12.il")
    private val badTlds = listOf(
        ".xyz", ".top", ".click", ".link", ".icu", ".shop", ".online", ".site", ".live",
        ".vip", ".bet", ".win", ".info", ".cn", ".ru", ".rest", ".monster", ".cfd", ".sbs",
    )

    // Keyword groups are matched on the "compact" form (letters only, finals folded),
    // so write them without spaces and with regular (non-final) letters.
    private val removal = kw("להסרה", "להסירהשב", "הסרהשב", "להסרהשלח", "stop", "unsubscribe", "optout")
    private val loan = kw(
        "הלוואה", "הלוואות", "הלואה", "אשראיחוץבנקאי", "ללאבדיקתbdi", "bdi", "מוגבליבנק", "מוגבלימ",
        "מימוניעד", "כסףמהיר", "קבלתכסף", "איחודהלוואות", "מחזורמשכנתא", "loan",
    )
    private val gambling = kw(
        "קזינו", "הימורי", "הימור", "בונוסהפקדה", "בונוסשל", "ספינימ", "סלוטימ", "casino", "betting",
        "freespins", "slots", "הפקדהראשונה", "ההפקדההראשונה", "deposit",
    )
    private val investment = kw(
        "קריפטו", "ביטקוינ", "תשואהשל", "רווחיומי", "רווחשבועי", "השקעהבטוחה", "מסחראוטומטי", "פורקס",
        "forex", "crypto", "bitcoin", "קבוצתהשקעות", "סיגנלימ", "מניותחמות",
    )
    private val jobScam = kw(
        "עבודהמהבית", "משרהמהבית", "מהטלפונשלכ", "ללאניסיונ", "לשעהמהבית", "כתבוליבוואטסאפ", "כתבולי",
        "workfromhome", "workingfromyourphone", "earnupto", "parttimejob", "recruitment", "hrteam",
        "whatsappme", "perday", "dailyincome",
    )
    private val parcel = kw("חבילה", "החבילה", "משלוח", "המשלוח", "דוארישראל", "israelpost", "parcel", "package", "delivery", "שליח")
    private val payment = kw("תשלומ", "מכס", "דמימשלוח", "לשלמ", "להסדיר", "customs", "payment", "fee")
    private val prize = kw(
        "זכית", "זכיתה", "זכייה", "זכיה", "נבחרתל", "הגרלה", "מתנהחינמ", "שובר", "פרסשל",
        "youwon", "winner", "congratulations", "giftcard", "freegift",
    )
    private val phishing = kw(
        "חשבונכנחסמ", "החשבונשלכנחסמ", "חשבונכהוקפא", "כרטיסכנחסמ", "אמתאתפרטי", "עדכנפרטי", "עדכנואתפרטי",
        "פרטיהכרטיס", "פעילותחשודה", "נדרשאימות", "יישלאמת", "verifyyour", "accountsuspended",
        "accountlocked", "unusualactivity", "confirmyour", "החזרמס",
    )
    private val urgency = kw(
        "רקהיומ", "הזדמנותאחרונה", "דחופ", "נשארומקומות", "נשארורק", "תוכ24שעות", "עדחצות", "לזמנמוגבל",
        "urgent", "lastchance", "todayonly", "actnow", "limitedtime",
    )
    private val waGroup = kw("chatwhatsappcom", "הצטרפולקבוצ", "הצטרפולקבוצה", "joinourgroup", "telegram", "טלגרמ")
    private val otp = kw(
        "קודהאימות", "קודאימות", "קודהזיהוי", "קודחדפעמי", "סיסמהחדפעמית", "verificationcode",
        "yourcode", "otp", "passcode", "codeis", "הקודשלכ", "קודכניסה",
    )

    private val codeWords = kw("קוד", "סיסמה", "אימות", "code", "pin", "otp", "login", "verify", "verification", "passcode")
    private val codeDigits = Regex("(?<!\\d)\\d{4,8}(?!\\d)")

    /** Looks like a one-time / verification code SMS (what SMS bombers trigger). */
    fun looksLikeCode(body: String): Boolean {
        val compact = TextNormalizer.compact(body)
        return codeDigits.containsMatchIn(body) && (otp.anyIn(compact) || codeWords.anyIn(compact))
    }

    private fun kw(vararg words: String): List<String> = words.map { TextNormalizer.compact(it) }.filter { it.isNotEmpty() }
    private fun List<String>.anyIn(compact: String) = any { compact.contains(it) }

    fun evaluate(sender: String, body: String, senderIsContact: Boolean): List<RuleHit> {
        val hits = mutableListOf<RuleHit>()
        val clean = TextNormalizer.clean(body)
        val compact = TextNormalizer.compact(body)
        val urls = TextNormalizer.findUrls(body)
        val hasUrl = urls.isNotEmpty()
        val stranger = !senderIsContact && TextNormalizer.isNumericSender(sender)

        if (compact.take(30).contains("פרסומת")) hits += RuleHit(Reason.AD_LABEL, 2.2)
        if (removal.anyIn(compact) || Regex("(^|\\s)הסר($|\\s|[.!,])").containsMatchIn(clean)) {
            hits += RuleHit(Reason.REMOVAL_TEXT, 1.2)
        }

        if (shorteners.any { clean.contains(it) }) hits += RuleHit(Reason.SHORT_LINK, 1.6)
        val israeliOnly = hasUrl && urls.all { u -> israeliTlds.any { hostOf(u).endsWith(it) } }
        if (hasUrl) {
            hits += RuleHit(Reason.HAS_LINK, if (israeliOnly) 0.2 else 0.6)
            if (urls.any { u -> badTlds.any { tld -> hostOf(u).endsWith(tld) } }) hits += RuleHit(Reason.SUSPICIOUS_DOMAIN, 1.4)
            if (stranger && !israeliOnly) hits += RuleHit(Reason.LINK_FROM_STRANGER, 0.9)
        }
        if (waGroup.anyIn(compact) || urls.any { it.contains("chat.whatsapp.com") || it.contains("t.me/") }) {
            hits += RuleHit(Reason.WHATSAPP_GROUP, 1.3)
        }

        if (loan.anyIn(compact)) hits += RuleHit(Reason.LOAN, 1.7)
        if (gambling.anyIn(compact)) hits += RuleHit(Reason.GAMBLING, 2.6)
        val jobHits = jobScam.count { compact.contains(it) }
        if (jobHits > 0) hits += RuleHit(Reason.JOB_SCAM, if (jobHits >= 2) 2.2 else 1.0)
        if (investment.anyIn(compact)) hits += RuleHit(Reason.INVESTMENT, 1.6)

        val parcelHit = parcel.anyIn(compact)
        if (parcelHit && hasUrl && payment.anyIn(compact)) hits += RuleHit(Reason.PARCEL_SCAM, 2.6)
        else if (parcelHit && hasUrl && stranger) hits += RuleHit(Reason.PARCEL_SCAM, 1.0)

        if (prize.anyIn(compact)) hits += RuleHit(Reason.PRIZE, if (hasUrl) 1.4 else 0.8)
        if (phishing.anyIn(compact)) hits += RuleHit(Reason.PHISHING, if (hasUrl) 2.6 else 1.2)
        if (urgency.anyIn(compact)) hits += RuleHit(Reason.URGENCY, 0.5)
        if (isObfuscated(body)) hits += RuleHit(Reason.OBFUSCATED, 1.0)

        if (TextNormalizer.isInternational(sender)) hits += RuleHit(Reason.INTERNATIONAL_SENDER, 0.9)
        else if (stranger) hits += RuleHit(Reason.UNKNOWN_SENDER, 0.3)

        // Things that look legitimate pull the score down.
        if (otp.anyIn(compact) && Regex("\\d{4,8}").containsMatchIn(body) && !hasUrl) {
            hits += RuleHit(Reason.VERIFICATION_CODE, -3.0)
        }
        if (!hasUrl && clean.length in 1..80 && hits.none { it.weight > 0.5 } && TextNormalizer.isNumericSender(sender)) {
            hits += RuleHit(Reason.CONVERSATIONAL, -0.8)
        }
        return hits
    }

    private fun hostOf(url: String): String =
        url.removePrefix("https://").removePrefix("http://").removePrefix("www.").substringBefore('/').substringBefore('?')

    /** Letters split by dots/spaces ("ה.ל.ו.ו.א.ה") or Latin look-alikes inside Hebrew words. */
    private fun isObfuscated(body: String): Boolean {
        val spaced = Regex("(?:[\\p{L}][.\\-_*•·]\\s?){4,}[\\p{L}]").containsMatchIn(body) ||
            Regex("(?:[\u05D0-\u05EA]\\s){4,}[\u05D0-\u05EA]").containsMatchIn(body)
        val mixedWord = Regex("[\u05D0-\u05EA][a-zA-Z][\u05D0-\u05EA]|[a-zA-Z][\u05D0-\u05EA][a-zA-Z]").containsMatchIn(body)
        return spaced || mixedWord
    }
}
