import XCTest
@testable import AntiSpamEngine

/// Same checks as the Android SpamEngineTest, on the same seed and held-out data.
final class EngineTests: XCTestCase {
    private var engine: SpamEngine!
    private let config = EngineConfig(floodProtection: false)

    private static let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    private func read(_ path: String) throws -> String {
        try String(contentsOf: Self.repoRoot.appendingPathComponent(path), encoding: .utf8)
    }

    override func setUpWithError() throws {
        engine = SpamEngine()
        XCTAssertEqual(engine.trainFromTSV(try read("app/src/main/assets/seed.tsv")), 100)
    }

    func testHoldoutAccuracy() throws {
        let rows = try read("app/src/test/resources/holdout.tsv")
            .split(separator: "\n").filter { !$0.hasPrefix("#") }
            .map { $0.split(separator: "\t", omittingEmptySubsequences: false).map(String.init) }
        var correct = 0
        for r in rows {
            let v = engine.classify(sender: r[1], body: r[3], senderIsContact: r[2] == "1", config: config)
            if v.isSpam == (r[0] == "spam") { correct += 1 } else { print("MISS \(r[0]): \(r[3]) p=\(v.probability)") }
        }
        XCTAssertGreaterThanOrEqual(correct, rows.count - 2, "accuracy \(correct)/\(rows.count)")
    }

    func testVerificationCodesAreNeverSpam() {
        XCTAssertFalse(engine.classify(sender: "Leumi", body: "קוד האימות שלך הוא 123456", config: config).isSpam)
        XCTAssertFalse(engine.classify(sender: "0501234567", body: "Your verification code is 998877", config: config).isSpam)
    }

    func testSpacedOutLettersAreCaught() {
        XCTAssertTrue(engine.classify(sender: "0521111111", body: "ה.ל.ו.ו.א.ה ללא בדיקת BDI", config: config).isSpam)
    }

    func testListsOverrideEverything() {
        var cfg = config
        cfg.allowedSenders = ["+972 50-123-4567"]
        cfg.blockedKeywords = ["פיצה"]
        XCTAssertFalse(engine.classify(sender: "0501234567", body: "פרסומת: הלוואה bit.ly/x", config: cfg).isSpam)
        XCTAssertTrue(engine.classify(sender: "0529999999", body: "מבצע פ י צ ה משפחתית", config: cfg).isSpam)
    }

    func testModelSurvivesSaveAndLoad() {
        let copy = NaiveBayes()
        XCTAssertTrue(copy.load(engine.model.serialize()))
        let t = "פרסומת: הלוואה מהירה"
        XCTAssertEqual(engine.model.score(t), copy.score(t), accuracy: 1e-9)
    }

    func testFeedbackMovesTheModel() {
        let text = "סדנת יוגה חדשה בעיר, בואו לנסות שיעור ראשון"
        let before = engine.model.score(text)
        for _ in 0..<3 { engine.model.learn(text, isSpam: true) }
        XCTAssertGreaterThan(engine.model.score(text), before)
    }

    // MARK: SMS bombing

    private let codes = [
        ("Wolt", "Your Wolt verification code is 4821"),
        ("Bolt", "<#> 551209 is your Bolt code"),
        ("Gett", "קוד האימות שלך ל-Gett הוא 7714"),
        ("Shufersal", "קוד הכניסה שלך: 902211"),
        ("Leumi", "קוד חד פעמי: 118274"),
    ]

    func testBurstOfCodesIsAFlood() {
        let cfg = EngineConfig()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let v = codes.enumerated().map { i, c in
            engine.classify(sender: c.0, body: c.1, config: cfg, now: t0.addingTimeInterval(Double(i) * 10))
        }
        XCTAssertFalse(v[0].isSpam)
        XCTAssertFalse(v[1].isSpam)
        XCTAssertTrue(v[2].isSpam)
        XCTAssertEqual(v[4].source, .flood)
    }

    func testRetryingOneLoginIsNotAFlood() {
        let cfg = EngineConfig()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        let v = (0..<4).map { i in
            engine.classify(sender: "Leumi", body: "קוד האימות שלך הוא 66120\(i)", config: cfg, now: t0.addingTimeInterval(Double(i) * 20))
        }
        XCTAssertTrue(v.allSatisfy { !$0.isSpam })
    }

    func testFloodEndsAfterQuietPeriod() {
        let cfg = EngineConfig()
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        for (i, c) in codes.enumerated() {
            _ = engine.classify(sender: c.0, body: c.1, config: cfg, now: t0.addingTimeInterval(Double(i) * 5))
        }
        XCTAssertTrue(engine.flood.isActive(now: t0.addingTimeInterval(60)))
        XCTAssertFalse(engine.flood.isActive(now: t0.addingTimeInterval(20 * 60)))
    }

    func testManualShieldJunksStrangersButNotAllowedSenders() {
        var cfg = config
        cfg.shieldActive = true
        cfg.allowedSenders = ["0501112222"]
        XCTAssertTrue(engine.classify(sender: "Wolt", body: "Your code is 1234", config: cfg).isSpam)
        XCTAssertFalse(engine.classify(sender: "0501112222", body: "מה קורה?", config: cfg).isSpam)
    }
}
