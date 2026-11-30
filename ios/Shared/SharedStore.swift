import Foundation

/// Settings the app writes and the SMS filter reads.
struct FilterSettings: Codable, Equatable {
    var threshold = 0.70
    var blockInternational = false
    var floodProtection = true
    var blockedSenders: [String] = []
    var allowedSenders: [String] = []
    var blockedKeywords: [String] = []
    /// Manual bombing shield end time. `Date.distantFuture` = until turned off.
    var shieldUntil: Date?

    func shieldActive(now: Date = Date()) -> Bool {
        guard let until = shieldUntil else { return false }
        return until > now
    }

    func engineConfig(now: Date = Date()) -> EngineConfig {
        EngineConfig(
            threshold: threshold,
            blockedSenders: blockedSenders,
            allowedSenders: allowedSenders,
            blockedKeywords: blockedKeywords,
            blockInternational: blockInternational,
            floodProtection: floodProtection,
            shieldActive: shieldActive(now: now)
        )
    }
}

/// The app and the filter share data through an App Group. Apple only lets the
/// filter *read* it (it can never write anything, for privacy), so the app is
/// the only writer: settings, lists, the shield and the learned model.
enum SharedStore {
    static let groupID = "group.il.antispam.ios"

    private static var defaults: UserDefaults? { UserDefaults(suiteName: groupID) }
    private static var container: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupID)
    }

    /// False if the App Group isn't set up (e.g. a signing tool dropped it). The
    /// filter then still works, but only with built-in rules and default settings.
    static var isAvailable: Bool { container != nil }

    static func loadSettings() -> FilterSettings {
        guard let data = defaults?.data(forKey: "settings"),
              let s = try? JSONDecoder().decode(FilterSettings.self, from: data) else { return FilterSettings() }
        return s
    }

    static func save(_ settings: FilterSettings) {
        guard let data = try? JSONEncoder().encode(settings) else { return }
        defaults?.set(data, forKey: "settings")
    }

    private static var modelURL: URL? { container?.appendingPathComponent("model.tsv") }

    /// The learned model if the app saved one, otherwise trained fresh from the bundled examples.
    static func loadEngine() -> SpamEngine {
        let engine = SpamEngine()
        if let url = modelURL,
           let text = try? String(contentsOf: url, encoding: .utf8),
           engine.model.load(text) {
            return engine
        }
        if let seed = Bundle.main.url(forResource: "seed", withExtension: "tsv"),
           let text = try? String(contentsOf: seed, encoding: .utf8) {
            engine.trainFromTSV(text)
        }
        return engine
    }

    static func saveModel(_ engine: SpamEngine) {
        guard let url = modelURL else { return }
        try? engine.model.serialize().write(to: url, atomically: true, encoding: .utf8)
    }

    static func deleteModel() {
        guard let url = modelURL else { return }
        try? FileManager.default.removeItem(at: url)
    }
}
