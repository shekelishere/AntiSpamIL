import SwiftUI

@main
struct AntiSpamApp: App {
    @StateObject private var store = Store()

    var body: some Scene {
        WindowGroup {
            TabView {
                ProtectionView()
                    .tabItem { Label("Protection", systemImage: "shield.lefthalf.filled") }
                ListsView()
                    .tabItem { Label("Lists", systemImage: "list.bullet") }
                TestView()
                    .tabItem { Label("Test", systemImage: "magnifyingglass") }
            }
            .environmentObject(store)
            .tint(Color(red: 0, green: 0x38 / 255, blue: 0xB8 / 255))
        }
    }
}

/// App state. Every settings change is saved straight to the shared App Group,
/// where the SMS filter picks it up for the next message.
final class Store: ObservableObject {
    @Published var settings: FilterSettings {
        didSet { if settings != oldValue { SharedStore.save(settings) } }
    }
    @Published private(set) var spamExamples = 0
    @Published private(set) var hamExamples = 0
    private(set) var engine: SpamEngine

    init() {
        settings = SharedStore.loadSettings()
        engine = SharedStore.loadEngine()
        refreshCounts()
    }

    func check(sender: String, body: String) -> Verdict {
        engine.classify(sender: sender, body: body, config: settings.engineConfig(), track: false)
    }

    /// Your corrections count double compared to the built-in examples.
    func teach(_ text: String, isSpam: Bool) {
        engine.model.learn(text, isSpam: isSpam, weight: 2)
        SharedStore.saveModel(engine)
        refreshCounts()
    }

    func resetModel() {
        SharedStore.deleteModel()
        engine = SharedStore.loadEngine()
        refreshCounts()
    }

    /// nil minutes = until turned off.
    func startShield(minutes: Int?) {
        settings.shieldUntil = minutes.map { Date().addingTimeInterval(Double($0) * 60) } ?? .distantFuture
    }

    func stopShield() {
        settings.shieldUntil = nil
    }

    func add(_ value: String, to keyPath: WritableKeyPath<FilterSettings, [String]>) {
        let v = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !v.isEmpty, !settings[keyPath: keyPath].contains(v) else { return }
        settings[keyPath: keyPath].append(v)
    }

    private func refreshCounts() {
        spamExamples = engine.model.spamDocs
        hamExamples = engine.model.hamDocs
    }
}
