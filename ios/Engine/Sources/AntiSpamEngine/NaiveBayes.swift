import Foundation

/// Small on-device spam model: Naive Bayes over word tokens, word pairs and
/// character 3/4-grams (important for Hebrew, where prefixes glue onto words).
/// Same model and file format ("nb1") as the Android app.
final class NaiveBayes {
    private var counts: [String: [Int]] = [:]   // feature -> [spamDocs, hamDocs]
    private var docs = [0, 0]                     // [spam, ham]
    private let lock = NSLock()

    private static let spam = 0, ham = 1
    private static let alpha = 0.5
    private static let maxVocab = 60_000
    private static let placeholders: Set<String> = ["zurlz", "zphonez", "znumz"]

    var spamDocs: Int { lock.locked { docs[Self.spam] } }
    var hamDocs: Int { lock.locked { docs[Self.ham] } }

    func learn(_ text: String, isSpam: Bool, weight: Int = 1) {
        let c = isSpam ? Self.spam : Self.ham
        let feats = Self.features(text)
        lock.locked {
            docs[c] += weight
            for f in feats { counts[f, default: [0, 0]][c] += weight }
            if counts.count > Self.maxVocab { counts = counts.filter { $0.value[0] + $0.value[1] > 1 } }
        }
    }

    /// Log-odds that the text is spam, clipped to [-6, 6]. 0 = no opinion.
    func score(_ text: String) -> Double {
        let feats = Self.features(text)
        return lock.locked {
            let (s, h) = (Double(docs[Self.spam]), Double(docs[Self.ham]))
            guard s > 0, h > 0 else { return 0 }
            var sum = 0.0, n = 0
            for f in feats {
                guard let arr = counts[f], arr[0] + arr[1] >= 2 else { continue }
                let pSpam = (Double(arr[Self.spam]) + Self.alpha) / (s + 2 * Self.alpha)
                let pHam = (Double(arr[Self.ham]) + Self.alpha) / (h + 2 * Self.alpha)
                sum += log(pSpam / pHam)
                n += 1
            }
            guard n > 0 else { return 0 }
            return min(6, max(-6, (sum / Double(n)) * Double(n).squareRoot()))
        }
    }

    func serialize() -> String {
        lock.locked {
            var out = "nb1\t\(docs[0])\t\(docs[1])\n"
            for (f, arr) in counts where !f.contains("\t") && !f.contains("\n") {
                out += "\(f)\t\(arr[0])\t\(arr[1])\n"
            }
            return out
        }
    }

    @discardableResult
    func load(_ data: String) -> Bool {
        let lines = data.split(separator: "\n", omittingEmptySubsequences: true)
        guard let head = lines.first?.split(separator: "\t"), head.count == 3, head[0] == "nb1" else { return false }
        var newCounts: [String: [Int]] = [:]
        for line in lines.dropFirst() {
            let p = line.split(separator: "\t", omittingEmptySubsequences: false)
            guard p.count == 3 else { continue }
            newCounts[String(p[0])] = [Int(p[1]) ?? 0, Int(p[2]) ?? 0]
        }
        lock.locked {
            docs = [Int(head[1]) ?? 0, Int(head[2]) ?? 0]
            counts = newCounts
        }
        return true
    }

    static func features(_ text: String) -> Set<String> {
        let t = TextNormalizer.forModel(text)
        var out = Set<String>()
        let words = t.split(separator: " ")
            .map { String($0.filter { $0.isLetter || $0.isNumber }) }
            .filter { !$0.isEmpty }
        for (i, w) in words.enumerated() {
            if w.count >= 2 { out.insert("w:\(w)") }
            if i > 0 { out.insert("b:\(words[i - 1])_\(w)") }
            if w.count >= 3 && !placeholders.contains(w) {
                let padded = Array("^\(w)$")
                for n in 3...4 where padded.count >= n {
                    for k in 0...(padded.count - n) { out.insert("c:" + String(padded[k..<(k + n)])) }
                }
            }
        }
        return out
    }
}

extension NSLock {
    /// Run `body` while holding the lock (works on every iOS version we support).
    func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }
}
