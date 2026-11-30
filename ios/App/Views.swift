import SwiftUI

// MARK: - Protection

struct ProtectionView: View {
    @EnvironmentObject private var store: Store
    @State private var confirmReset = false
    @State private var now = Date()
    private let clock = Timer.publish(every: 30, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            Form {
                shieldSection

                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Turn on the filter once:")
                            .font(.headline)
                        Text("Settings → Apps → Messages → Unknown & Spam → SMS Filtering → Anti-Spam IL")
                        Text("On older iOS: Settings → Messages → Unknown & Spam.")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                } footer: {
                    Text("iOS only lets the filter see SMS from numbers that aren't in your contacts. Messages it marks as spam go to the Junk list without a notification. iMessages aren't filtered.")
                }

                if !SharedStore.isAvailable {
                    Section {
                        Label("Settings can't reach the filter on this install, so it uses the built-in rules only.", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                }

                Section {
                    Toggle("Auto-detect SMS bombing", isOn: $store.settings.floodProtection)
                } footer: {
                    Text("Catches a burst of codes from several services. iOS doesn't always keep the filter running between messages, so if a flood gets through, use the shield above.")
                }

                Section {
                    Slider(value: sensitivity, in: 0...1, step: 0.25)
                    Text(sensitivityLabel).bold()
                    Toggle("Block all foreign numbers", isOn: $store.settings.blockInternational)
                } header: {
                    Text("Sensitivity")
                } footer: {
                    Text("Strict catches more spam but may junk a real message now and then.")
                }

                Section {
                    Text("Learned from \(store.spamExamples) spam and \(store.hamExamples) normal examples. Teach it more on the Test tab.")
                    Button("Reset model", role: .destructive) { confirmReset = true }
                } header: {
                    Text("Learning model")
                }
            }
            .navigationTitle("Anti-Spam IL")
            .onReceive(clock) { now = $0 }
            .onAppear { now = Date() }
            .confirmationDialog("Forget everything you taught it?", isPresented: $confirmReset, titleVisibility: .visible) {
                Button("Reset model", role: .destructive) { store.resetModel() }
            }
        }
    }

    private var shieldSection: some View {
        Section {
                if store.settings.shieldActive(now: now) {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Shield is on", systemImage: "shield.fill")
                            .font(.title3.bold())
                            .foregroundStyle(.red)
                        if let until = store.settings.shieldUntil, until != .distantFuture {
                            Text("Until \(until, style: .time)")
                        } else {
                            Text("Until you turn it off")
                        }
                    }
                    .padding(.vertical, 4)
                    Button("Turn off shield", role: .destructive) { store.stopShield(); now = Date() }
                } else {
                    Button("Shield for 30 minutes") { store.startShield(minutes: 30); now = Date() }
                    Button("Shield for 1 hour") { store.startShield(minutes: 60); now = Date() }
                    Button("Shield for 3 hours") { store.startShield(minutes: 180); now = Date() }
                    Button("Shield until I turn it off") { store.startShield(minutes: nil); now = Date() }
                }
            } header: {
                Text("Being bombed with SMS?")
            } footer: {
                Text("While the shield is on, every SMS from a number that isn't in your contacts goes straight to Junk, with no notification. Codes you need are still readable in Junk. Your contacts and \"always allowed\" senders get through.")
            }
    }

    // Slider 0...1 maps to threshold 0.90 (relaxed) ... 0.50 (strict).
    private var sensitivity: Binding<Double> {
        Binding(
            get: { (0.90 - store.settings.threshold) / 0.40 },
            set: { store.settings.threshold = 0.90 - 0.40 * $0 }
        )
    }

    private var sensitivityLabel: LocalizedStringKey {
        let s = sensitivity.wrappedValue
        if s < 0.34 { return "Relaxed" }
        if s < 0.67 { return "Balanced" }
        return "Strict"
    }
}

// MARK: - Lists

struct ListsView: View {
    var body: some View {
        NavigationStack {
            Form {
                EditableList(title: "Blocked senders", placeholder: "Number or sender name", keyPath: \.blockedSenders)
                EditableList(title: "Always allowed", placeholder: "Number or sender name", keyPath: \.allowedSenders)
                EditableList(title: "Blocked words", placeholder: "Word or phrase", keyPath: \.blockedKeywords)
            }
            .navigationTitle("Lists")
        }
    }
}

private struct EditableList: View {
    @EnvironmentObject private var store: Store
    let title: LocalizedStringKey
    let placeholder: LocalizedStringKey
    let keyPath: WritableKeyPath<FilterSettings, [String]>
    @State private var text = ""

    var body: some View {
        Section {
            HStack {
                TextField(placeholder, text: $text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .onSubmit(add)
                Button(action: add) { Image(systemName: "plus.circle.fill") }
                    .disabled(text.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            ForEach(store.settings[keyPath: keyPath], id: \.self) { Text(verbatim: $0) }
                .onDelete { store.settings[keyPath: keyPath].remove(atOffsets: $0) }
        } header: {
            Text(title)
        } footer: {
            Text("Swipe left on an item to remove it.")
        }
    }

    private func add() {
        store.add(text, to: keyPath)
        text = ""
    }
}

// MARK: - Test

struct TestView: View {
    @EnvironmentObject private var store: Store
    @State private var sender = "0521234567"
    @State private var message = ""
    @State private var verdict: Verdict?
    @State private var taught = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Sender", text: $sender)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("Paste a message", text: $message, axis: .vertical)
                        .lineLimit(4...10)
                        .onChange(of: message) { _ in verdict = nil }
                    Button("Check") {
                        verdict = store.check(sender: sender, body: message)
                        taught = false
                    }
                    .disabled(message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    Text("iOS doesn't let apps read your texts, so this is how you teach the model: paste a message and tell it what it is.")
                }

                if let v = verdict {
                    Section {
                        HStack {
                            Text(v.isSpam ? "Spam" : "Looks fine")
                                .font(.headline)
                                .foregroundStyle(v.isSpam ? .red : .green)
                            Spacer()
                            Text(verbatim: "\(Int(v.probability * 100))%")
                                .foregroundStyle(.secondary)
                        }
                        ForEach(v.reasons, id: \.self) { r in
                            Label(reasonLabel(r), systemImage: "smallcircle.filled.circle")
                                .font(.subheadline)
                        }
                    }
                    Section {
                        Button("Teach: spam") { store.teach(message, isSpam: true); taught = true }
                        Button("Teach: not spam") { store.teach(message, isSpam: false); taught = true }
                        if taught {
                            Text("Saved. The filter uses it from the next message.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Test")
        }
    }
}

func reasonLabel(_ r: Reason) -> LocalizedStringKey {
    switch r {
    case .adLabel: return "Marked as an ad (פרסומת)"
    case .removalText: return "Has an unsubscribe line"
    case .shortLink: return "Shortened link"
    case .suspiciousDomain: return "Suspicious website"
    case .hasLink: return "Contains a link"
    case .linkFromStranger: return "Link from an unknown number"
    case .whatsappGroup: return "Group invite (WhatsApp/Telegram)"
    case .loan: return "Loan offer"
    case .jobScam: return "Too-good-to-be-true job"
    case .gambling: return "Gambling"
    case .investment: return "Investment or crypto pitch"
    case .parcelScam: return "Fake parcel payment"
    case .prize: return "\"You won\" prize"
    case .phishing: return "Asks you to verify your account"
    case .urgency: return "Pressure to act now"
    case .obfuscated: return "Disguised letters"
    case .brandImpersonation: return "Pretends to be a bank or company, links elsewhere"
    case .codeTheft: return "Asks you to pass on a code (account takeover)"
    case .billScam: return "Fake debt, fine or toll payment"
    case .officialLink: return "Links only to the real official website"
    case .unknownSender: return "Unknown number"
    case .internationalSender: return "Foreign number"
    case .verificationCode: return "Verification code"
    case .conversational: return "Short personal message"
    case .modelSpam: return "Model: looks like spam"
    case .modelHam: return "Model: looks normal"
    case .blockedSender: return "Blocked sender"
    case .blockedKeyword: return "Blocked word"
    case .allowedSender: return "Allowed sender"
    case .contact: return "From a contact"
    case .flood: return "Part of an SMS bombing"
    case .shield: return "Bombing shield is on"
    }
}
