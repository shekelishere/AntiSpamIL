import Foundation

/// Small wrapper so the regexes read like the Android (Kotlin) version.
struct Rx {
    let re: NSRegularExpression

    init(_ pattern: String, caseInsensitive: Bool = false) {
        // Patterns are constants written by us; a bad one is a programming error.
        re = try! NSRegularExpression(pattern: pattern, options: caseInsensitive ? [.caseInsensitive] : [])
    }

    private func range(_ s: String) -> NSRange { NSRange(s.startIndex..., in: s) }

    func matches(_ s: String) -> Bool { re.firstMatch(in: s, range: range(s)) != nil }

    func replace(_ s: String, with template: String) -> String {
        re.stringByReplacingMatches(in: s, range: range(s), withTemplate: template)
    }

    func all(_ s: String) -> [String] {
        re.matches(in: s, range: range(s)).compactMap { m in Range(m.range, in: s).map { String(s[$0]) } }
    }
}

/// Cleans SMS text so tricks like niqqud, invisible characters, final letters
/// and "ה.ל.ו.ו.א.ה"-style spacing don't hide spam words. Same logic as Android.
enum TextNormalizer {
    private static let niqqud = Rx(#"[\x{0591}-\x{05C7}]"#)
    private static let invisible = Rx(#"[\x{00AD}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]"#)
    private static let whitespace = Rx(#"\s+"#)
    static let url = Rx(
        #"\b((?:https?://|www\.)\S+|[a-z0-9-]{2,}(?:\.[a-z0-9-]{2,})*\.(?:com|co\.il|gov\.il|org\.il|muni\.il|ac\.il|net\.il|org|net|info|xyz|top|click|link|icu|shop|online|site|live|ly|me|gl|gd|io|cc|to|app|li|uz|id|at|in|ru|cn|vip|bet|win|gy|ee|de|fr|ws|su|pw|tk|ml|ga|cf|buzz|club|cfd|sbs|rest|monster|cyou|bond|lat|support|loan|mobi)(?:/\S*)?)"#,
        caseInsensitive: true
    )
    private static let phone = Rx(#"(?:\+?972[-\s]?|0)(?:[23489]|5\d|7\d)[-\s]?\d{3}[-\s]?\d{4}"#)
    private static let number = Rx(#"\d+"#)

    private static let finals: [Character: Character] = ["ך": "כ", "ם": "מ", "ן": "נ", "ף": "פ", "ץ": "צ"]

    /// Fancy-font and full-width letters folded to plain ones (Unicode NFKC).
    /// Spammers use them to slip past keyword filters.
    static func fold(_ text: String) -> String {
        invisible.replace(text, with: "").precomposedStringWithCompatibilityMapping
    }

    /// Lowercase, no niqqud, no invisible chars, fancy fonts folded, Hebrew final letters folded.
    static func clean(_ text: String) -> String {
        var t = fold(text)
        t = niqqud.replace(t, with: "")
        t = t.lowercased()
        t = String(t.map { finals[$0] ?? $0 })
        return whitespace.replace(t, with: " ").trimmingCharacters(in: .whitespaces)
    }

    /// Letters and digits only — defeats "ה ל ו ו א ה" or "הל.וו.אה" spacing tricks.
    static func compact(_ text: String) -> String {
        String(clean(text).filter { $0.isLetter || $0.isNumber })
    }

    /// Text prepared for the model: URLs, phones and numbers become tokens.
    static func forModel(_ text: String) -> String {
        var t = clean(text)
        t = url.replace(t, with: " zurlz ")
        t = phone.replace(t, with: " zphonez ")
        t = number.replace(t, with: " znumz ")
        return whitespace.replace(t, with: " ").trimmingCharacters(in: .whitespaces)
    }

    static func findUrls(_ text: String) -> [String] {
        url.all(fold(text)).map { $0.lowercased() }
    }

    /// "https://www.Leumi.co.il/x?y" -> "leumi.co.il"
    static func hostOf(_ url: String) -> String {
        var u = url.lowercased()
        for p in ["https://", "http://", "www."] where u.hasPrefix(p) { u.removeFirst(p.count) }
        for c in ["/", "?", "#"] as [Character] { if let i = u.firstIndex(of: c) { u = String(u[..<i]) } }
        if let i = u.lastIndex(of: "@") { u = String(u[u.index(after: i)...]) }
        if let i = u.firstIndex(of: ":") { u = String(u[..<i]) }
        while let last = u.last, ".,!)".contains(last) { u.removeLast() }
        return u
    }

    /// True if `host` is `domain` itself or one of its subdomains (so "leumi.co.il.evil.xyz" is not).
    static func hostIs(_ host: String, _ domain: String) -> Bool {
        host == domain || host.hasSuffix("." + domain)
    }

    private static func isNumericChar(_ c: Character) -> Bool { c.isASCII && (c.isNumber || "+-() ".contains(c)) }

    /// "+972 50-123-4567" -> "0501234567"; alphanumeric sender IDs -> lowercase.
    static func normalizeSender(_ sender: String) -> String {
        let s = sender.trimmingCharacters(in: .whitespaces)
        let digits = String(s.filter { $0.isASCII && $0.isNumber })
        let looksNumeric = !s.isEmpty && s.allSatisfy(isNumericChar)
        if !looksNumeric { return s.lowercased() }
        if digits.hasPrefix("972") && digits.count >= 11 { return "0" + digits.dropFirst(3) }
        return digits
    }

    static func isNumericSender(_ sender: String) -> Bool {
        let s = sender.trimmingCharacters(in: .whitespaces)
        return !s.isEmpty && s.filter { $0.isASCII && $0.isNumber }.count >= 5 && s.allSatisfy(isNumericChar)
    }

    /// True for numbers that are clearly not Israeli.
    static func isInternational(_ sender: String) -> Bool {
        let s = sender.trimmingCharacters(in: .whitespaces)
        guard isNumericSender(s) else { return false }
        let digits = String(s.filter { $0.isASCII && $0.isNumber })
        return (s.hasPrefix("+") || s.hasPrefix("00")) && !digits.hasPrefix("972") && !digits.hasPrefix("00972")
    }
}
