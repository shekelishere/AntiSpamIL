import Foundation

struct EngineConfig {
    /// Probability above which a message counts as spam. Lower = stricter.
    var threshold: Double = 0.70
    var blockedSenders: [String] = []
    var allowedSenders: [String] = []
    var blockedKeywords: [String] = []
    var blockInternational = false
    /// Silence bursts of messages/codes from unknown senders (SMS bombing).
    var floodProtection = true
    /// Manual "I'm being bombed" shield: every non-allowed message is junk.
    var shieldActive = false
}

enum Source { case allowList, blockList, contact, flood, shield, engine }

struct Verdict {
    let isSpam: Bool
    let probability: Double
    let reasons: [Reason]
    let ruleScore: Double
    let modelScore: Double
    let source: Source
}

/// Detects SMS bombing: a burst of messages or verification codes from
/// unknown senders within a couple of minutes. Same thresholds as Android.
final class FloodGuard {
    var messageThreshold = 6
    var codeThreshold = 3
    var window: TimeInterval = 120
    var cooldown: TimeInterval = 300

    private struct Hit { let time: Date; let isCode: Bool; let sender: String }
    private var recent: [Hit] = []
    private(set) var floodSince: Date?
    private(set) var lastFloodMessage = Date.distantPast
    private(set) var silencedCount = 0
    private let lock = NSLock()

    func record(now: Date, sender: String, body: String) -> Bool {
        let hit = Hit(time: now, isCode: Rules.looksLikeCode(body), sender: TextNormalizer.normalizeSender(sender))
        return lock.locked {
            expire(now)
            recent.append(hit)
            recent.removeAll { now.timeIntervalSince($0.time) > window }
            let codes = recent.filter(\.isCode)
            let codeSenders = Set(codes.map(\.sender)).count
            let burst = recent.count >= messageThreshold || (codes.count >= codeThreshold && codeSenders >= 2)
            if floodSince == nil && burst {
                floodSince = now
                silencedCount = 0
            }
            guard floodSince != nil else { return false }
            lastFloodMessage = now
            silencedCount += 1
            return true
        }
    }

    func isActive(now: Date) -> Bool {
        lock.locked {
            expire(now)
            return floodSince != nil
        }
    }

    private func expire(_ now: Date) {
        if floodSince != nil && now.timeIntervalSince(lastFloodMessage) > cooldown {
            floodSince = nil
            silencedCount = 0
            recent.removeAll()
        }
    }
}

/// Combines the user's lists, the Israeli rules and the learned model into one verdict.
final class SpamEngine {
    let model: NaiveBayes
    let flood: FloodGuard

    static let bias = -2.0
    static let modelWeight = 0.7

    init(model: NaiveBayes = NaiveBayes(), flood: FloodGuard = FloodGuard()) {
        self.model = model
        self.flood = flood
    }

    /// - Parameter track: false for "what if" checks so they don't count towards bombing detection.
    func classify(
        sender: String,
        body: String,
        senderIsContact: Bool = false,
        config: EngineConfig,
        now: Date = Date(),
        track: Bool = true
    ) -> Verdict {
        let s = TextNormalizer.normalizeSender(sender)
        if config.allowedSenders.contains(where: { TextNormalizer.normalizeSender($0) == s }) {
            return Verdict(isSpam: false, probability: 0, reasons: [.allowedSender], ruleScore: 0, modelScore: 0, source: .allowList)
        }
        if config.blockedSenders.contains(where: { TextNormalizer.normalizeSender($0) == s }) {
            return Verdict(isSpam: true, probability: 1, reasons: [.blockedSender], ruleScore: 0, modelScore: 0, source: .blockList)
        }
        let compact = TextNormalizer.compact(body)
        if config.blockedKeywords.contains(where: { k in
            let c = TextNormalizer.compact(k)
            return !c.isEmpty && compact.contains(c)
        }) {
            return Verdict(isSpam: true, probability: 1, reasons: [.blockedKeyword], ruleScore: 0, modelScore: 0, source: .blockList)
        }
        if config.blockInternational && TextNormalizer.isInternational(sender) {
            return Verdict(isSpam: true, probability: 1, reasons: [.internationalSender], ruleScore: 0, modelScore: 0, source: .blockList)
        }
        if senderIsContact {
            return Verdict(isSpam: false, probability: 0, reasons: [.contact], ruleScore: 0, modelScore: 0, source: .contact)
        }
        if config.shieldActive {
            return Verdict(isSpam: true, probability: 1, reasons: [.shield], ruleScore: 0, modelScore: 0, source: .shield)
        }

        let hits = Rules.evaluate(sender: sender, body: body, senderIsContact: senderIsContact)
        if config.floodProtection && track && flood.record(now: now, sender: sender, body: body) {
            let reasons = [Reason.flood] + hits.filter { $0.weight > 0 }.map(\.reason)
            return Verdict(isSpam: true, probability: 1, reasons: reasons, ruleScore: 0, modelScore: 0, source: .flood)
        }

        let ruleScore = hits.reduce(0) { $0 + $1.weight }
        let modelScore = model.score(body)
        let total = Self.bias + ruleScore + Self.modelWeight * modelScore
        let p = 1 / (1 + exp(-total))

        var reasons = hits.sorted { abs($0.weight) > abs($1.weight) }.map(\.reason)
        if modelScore >= 1 { reasons.append(.modelSpam) }
        if modelScore <= -1 { reasons.append(.modelHam) }
        return Verdict(isSpam: p >= config.threshold, probability: p, reasons: reasons,
                       ruleScore: ruleScore, modelScore: modelScore, source: .engine)
    }

    /// Train from a TSV of "spam|ham<TAB>text" lines (the bundled seed set).
    @discardableResult
    func trainFromTSV(_ tsv: String) -> Int {
        var n = 0
        for line in tsv.split(separator: "\n") where !line.hasPrefix("#") {
            guard let tab = line.firstIndex(of: "\t") else { continue }
            let label = line[..<tab].trimmingCharacters(in: .whitespaces)
            let text = String(line[line.index(after: tab)...]).replacingOccurrences(of: "\\n", with: "\n")
            switch label {
            case "spam": model.learn(text, isSpam: true); n += 1
            case "ham": model.learn(text, isSpam: false); n += 1
            default: break
            }
        }
        return n
    }
}
