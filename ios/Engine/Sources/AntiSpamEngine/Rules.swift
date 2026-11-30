import Foundation

/// Why a message was judged the way it was. Same list as the Android app.
enum Reason: String, CaseIterable, Codable {
    case adLabel, removalText, shortLink, suspiciousDomain, hasLink, linkFromStranger, whatsappGroup
    case loan, jobScam, gambling, investment, parcelScam, prize, phishing, urgency, obfuscated
    case unknownSender, internationalSender, verificationCode, conversational
    case modelSpam, modelHam, blockedSender, blockedKeyword, allowedSender, contact, flood, shield
}

struct RuleHit {
    let reason: Reason
    let weight: Double
}

/// Hand-written rules tuned for Israeli SMS spam. Positive weight = spammy.
/// Kept in sync with app/src/main/java/il/antispam/engine/Rules.kt.
enum Rules {
    private static let shorteners = [
        "bit.ly", "tinyurl", "cutt.ly", "rb.gy", "t.ly", "is.gd", "tiny.cc", "shorturl.at",
        "did.li", "ej.uz", "s.id", "ow.ly", "rebrand.ly", "goo.gl", "t.co/", "short.gy",
        "lnk.to", "linktr.ee", "qrco.de", "u.to", "v.gd", "clck.ru", "2ly.link", "urlz.fr",
    ]
    private static let israeliTlds = [".co.il", ".gov.il", ".org.il", ".ac.il", ".muni.il", ".net.il", ".k12.il"]
    private static let badTlds = [
        ".xyz", ".top", ".click", ".link", ".icu", ".shop", ".online", ".site", ".live",
        ".vip", ".bet", ".win", ".info", ".cn", ".ru", ".rest", ".monster", ".cfd", ".sbs",
    ]

    // Matched on the "compact" form (letters only, finals folded).
    private static let removal = kw("להסרה", "להסירהשב", "הסרהשב", "להסרהשלח", "stop", "unsubscribe", "optout")
    private static let loan = kw(
        "הלוואה", "הלוואות", "הלואה", "אשראיחוץבנקאי", "ללאבדיקתbdi", "bdi", "מוגבליבנק", "מוגבלימ",
        "מימוניעד", "כסףמהיר", "קבלתכסף", "איחודהלוואות", "מחזורמשכנתא", "loan"
    )
    private static let gambling = kw(
        "קזינו", "הימורי", "הימור", "בונוסהפקדה", "בונוסשל", "ספינימ", "סלוטימ", "casino", "betting",
        "freespins", "slots", "הפקדהראשונה", "ההפקדההראשונה", "deposit"
    )
    private static let investment = kw(
        "קריפטו", "ביטקוינ", "תשואהשל", "רווחיומי", "רווחשבועי", "השקעהבטוחה", "מסחראוטומטי", "פורקס",
        "forex", "crypto", "bitcoin", "קבוצתהשקעות", "סיגנלימ", "מניותחמות"
    )
    private static let jobScam = kw(
        "עבודהמהבית", "משרהמהבית", "מהטלפונשלכ", "ללאניסיונ", "לשעהמהבית", "כתבוליבוואטסאפ", "כתבולי",
        "workfromhome", "workingfromyourphone", "earnupto", "parttimejob", "recruitment", "hrteam",
        "whatsappme", "perday", "dailyincome"
    )
    private static let parcel = kw("חבילה", "החבילה", "משלוח", "המשלוח", "דוארישראל", "israelpost", "parcel", "package", "delivery", "שליח")
    private static let payment = kw("תשלומ", "מכס", "דמימשלוח", "לשלמ", "להסדיר", "customs", "payment", "fee")
    private static let prize = kw(
        "זכית", "זכיתה", "זכייה", "זכיה", "נבחרתל", "הגרלה", "מתנהחינמ", "שובר", "פרסשל",
        "youwon", "winner", "congratulations", "giftcard", "freegift"
    )
    private static let phishing = kw(
        "חשבונכנחסמ", "החשבונשלכנחסמ", "חשבונכהוקפא", "כרטיסכנחסמ", "אמתאתפרטי", "עדכנפרטי", "עדכנואתפרטי",
        "פרטיהכרטיס", "פעילותחשודה", "נדרשאימות", "יישלאמת", "verifyyour", "accountsuspended",
        "accountlocked", "unusualactivity", "confirmyour", "החזרמס"
    )
    private static let urgency = kw(
        "רקהיומ", "הזדמנותאחרונה", "דחופ", "נשארומקומות", "נשארורק", "תוכ24שעות", "עדחצות", "לזמנמוגבל",
        "urgent", "lastchance", "todayonly", "actnow", "limitedtime"
    )
    private static let waGroup = kw("chatwhatsappcom", "הצטרפולקבוצ", "הצטרפולקבוצה", "joinourgroup", "telegram", "טלגרמ")
    private static let otp = kw(
        "קודהאימות", "קודאימות", "קודהזיהוי", "קודחדפעמי", "סיסמהחדפעמית", "verificationcode",
        "yourcode", "otp", "passcode", "codeis", "הקודשלכ", "קודכניסה"
    )
    private static let codeWords = kw("קוד", "סיסמה", "אימות", "code", "pin", "otp", "login", "verify", "verification", "passcode")

    private static let codeDigits = Rx(#"(?<!\d)\d{4,8}(?!\d)"#)
    private static let anyDigits = Rx(#"\d{4,8}"#)
    private static let lonelyRemove = Rx(#"(^|\s)הסר($|\s|[.!,])"#)
    private static let spacedDots = Rx(#"(?:\p{L}[.\-_*•·]\s?){4,}\p{L}"#)
    private static let spacedHebrew = Rx(#"(?:[\x{05D0}-\x{05EA}]\s){4,}[\x{05D0}-\x{05EA}]"#)
    private static let mixedWord = Rx(#"[\x{05D0}-\x{05EA}][a-zA-Z][\x{05D0}-\x{05EA}]|[a-zA-Z][\x{05D0}-\x{05EA}][a-zA-Z]"#)

    private static func kw(_ words: String...) -> [String] { words.map(TextNormalizer.compact).filter { !$0.isEmpty } }

    private static func anyIn(_ list: [String], _ compact: String) -> Bool { list.contains { compact.contains($0) } }

    /// Looks like a one-time / verification code SMS (what SMS bombers trigger).
    static func looksLikeCode(_ body: String) -> Bool {
        let compact = TextNormalizer.compact(body)
        return codeDigits.matches(body) && (anyIn(otp, compact) || anyIn(codeWords, compact))
    }

    static func evaluate(sender: String, body: String, senderIsContact: Bool) -> [RuleHit] {
        var hits: [RuleHit] = []
        let clean = TextNormalizer.clean(body)
        let compact = TextNormalizer.compact(body)
        let urls = TextNormalizer.findUrls(body)
        let hasUrl = !urls.isEmpty
        let stranger = !senderIsContact && TextNormalizer.isNumericSender(sender)

        if String(compact.prefix(30)).contains("פרסומת") { hits.append(.init(reason: .adLabel, weight: 2.2)) }
        if anyIn(removal, compact) || lonelyRemove.matches(clean) { hits.append(.init(reason: .removalText, weight: 1.2)) }

        if shorteners.contains(where: { clean.contains($0) }) { hits.append(.init(reason: .shortLink, weight: 1.6)) }
        let israeliOnly = hasUrl && urls.allSatisfy { u in israeliTlds.contains { hostOf(u).hasSuffix($0) } }
        if hasUrl {
            hits.append(.init(reason: .hasLink, weight: israeliOnly ? 0.2 : 0.6))
            if urls.contains(where: { u in badTlds.contains { hostOf(u).hasSuffix($0) } }) {
                hits.append(.init(reason: .suspiciousDomain, weight: 1.4))
            }
            if stranger && !israeliOnly { hits.append(.init(reason: .linkFromStranger, weight: 0.9)) }
        }
        if anyIn(waGroup, compact) || urls.contains(where: { $0.contains("chat.whatsapp.com") || $0.contains("t.me/") }) {
            hits.append(.init(reason: .whatsappGroup, weight: 1.3))
        }

        if anyIn(loan, compact) { hits.append(.init(reason: .loan, weight: 1.7)) }
        if anyIn(gambling, compact) { hits.append(.init(reason: .gambling, weight: 2.6)) }
        let jobHits = jobScam.filter { compact.contains($0) }.count
        if jobHits > 0 { hits.append(.init(reason: .jobScam, weight: jobHits >= 2 ? 2.2 : 1.0)) }
        if anyIn(investment, compact) { hits.append(.init(reason: .investment, weight: 1.6)) }

        let parcelHit = anyIn(parcel, compact)
        if parcelHit && hasUrl && anyIn(payment, compact) {
            hits.append(.init(reason: .parcelScam, weight: 2.6))
        } else if parcelHit && hasUrl && stranger {
            hits.append(.init(reason: .parcelScam, weight: 1.0))
        }

        if anyIn(prize, compact) { hits.append(.init(reason: .prize, weight: hasUrl ? 1.4 : 0.8)) }
        if anyIn(phishing, compact) { hits.append(.init(reason: .phishing, weight: hasUrl ? 2.6 : 1.2)) }
        if anyIn(urgency, compact) { hits.append(.init(reason: .urgency, weight: 0.5)) }
        if isObfuscated(body) { hits.append(.init(reason: .obfuscated, weight: 1.0)) }

        if TextNormalizer.isInternational(sender) {
            hits.append(.init(reason: .internationalSender, weight: 0.9))
        } else if stranger {
            hits.append(.init(reason: .unknownSender, weight: 0.3))
        }

        // Things that look legitimate pull the score down.
        if anyIn(otp, compact) && anyDigits.matches(body) && !hasUrl {
            hits.append(.init(reason: .verificationCode, weight: -3.0))
        }
        if !hasUrl && (1...80).contains(clean.utf16.count) && !hits.contains(where: { $0.weight > 0.5 })
            && TextNormalizer.isNumericSender(sender) {
            hits.append(.init(reason: .conversational, weight: -0.8))
        }
        return hits
    }

    private static func hostOf(_ url: String) -> String {
        var u = url
        for p in ["https://", "http://", "www."] where u.hasPrefix(p) { u.removeFirst(p.count) }
        if let i = u.firstIndex(of: "/") { u = String(u[..<i]) }
        if let i = u.firstIndex(of: "?") { u = String(u[..<i]) }
        return u
    }

    /// Letters split by dots/spaces ("ה.ל.ו.ו.א.ה") or Latin look-alikes inside Hebrew words.
    private static func isObfuscated(_ body: String) -> Bool {
        spacedDots.matches(body) || spacedHebrew.matches(body) || mixedWord.matches(body)
    }
}
