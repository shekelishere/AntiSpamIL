# Anti-Spam IL

An Android app that catches Israeli spam SMS and silences them. It checks each incoming SMS with Israel-specific rules and a small on-device learning model, then removes the spam notification so your phone doesn't buzz. Everything runs offline on the phone.

## SMS bombing shield

If someone floods your number (types it into dozens of sites so you get a storm of verification codes), the app notices the burst and silences the rest until the attack stops:

- Triggers when unknown senders send **6+ messages**, or **verification codes from 3+ messages across different services**, within 2 minutes. A few codes from one service (you retrying a login) doesn't trigger it.
- Your contacts and "always allowed" senders still get through.
- Optional: switch the phone to Do Not Disturb during the attack and back afterwards.
- Ends by itself after 5 quiet minutes, or tap **Turn off shield now**.

## What it catches

- Ads that start with **פרסומת** or include **להסרה / הסר**
- Fake Israel Post / customs / delivery-fee payment links
- "Your account/card is blocked, verify here" phishing
- Loans (ללא בדיקת BDI, מוגבלים), gambling, crypto/investment groups, "work from home" scams
- "זכית!" prizes, shortened links (bit.ly, cutt.ly, did.li…), sketchy domains (.xyz, .top, .click…)
- Fake bank / Israel Post / Kvish 6 / ביטוח לאומי / Netflix / PayPal messages: the message names the organisation but the link goes to some other site (`leumi-secure.com`, `kvish6-pay.top`)
- Fake debts, parking fines, toll bills and "your power will be cut off" notices with a payment link
- The WhatsApp-takeover trick: "I sent you a code by mistake, can you send it to me?"
- Links to bare IP addresses or punycode (`xn--`) look-alike domains
- Tricks like `ה.ל.ו.ו.א.ה`, spaced-out letters, niqqud, invisible characters, 𝐟𝐚𝐧𝐜𝐲 𝐟𝐨𝐧𝐭𝐬, full-width letters and Cyrillic look-alikes (`Lеumi`)

It never flags verification codes (קוד אימות, including WhatsApp-style `123-456`), and by default trusts your contacts. Messages whose links all go to the organisation's real website (leumi.co.il, israelpost.co.il, gov.il…) count as safer.

If something is silenced by mistake, tap **Not spam** on the silenced-message notice: the model learns from it and that sender always gets through from then on.

## How it decides

1. **Your lists first**: blocked senders, always-allowed senders, blocked words.
2. **Rules** (`engine/Rules.kt`): each rule adds or subtracts points.
3. **Learning model** (`engine/NaiveBayes.kt`): Naive Bayes over Hebrew-aware word and character n-grams. It starts from `assets/seed.tsv` and learns every time you tap **Spam / Not spam** in the Messages tab.
4. Points become a probability. Above your sensitivity threshold, the message counts as spam.

## Build and install

1. Open the `AntiSpamIL` folder in Android Studio (Ladybug or newer) and let Gradle sync.
2. Plug in your phone with USB debugging on and press **Run**, or use **Build → Build APK(s)** and copy the APK to the phone.
3. In the app's **Protection** tab, tap **Allow** for each permission, and turn on **Notification access**.
4. If Android shows **"Restricted setting"** (sideloaded apps on Android 13+): Settings → Apps → Anti-Spam IL → ⋮ → **Allow restricted settings**, then try again.

## Updating

Every GitHub build has a higher version number (1.N), so a new APK installs as an update. For that to work the APK must be signed with the same key every time: put a keystore (base64) in the repository secret `DEBUG_KEYSTORE_B64`. Without that secret, each build gets a random key and you have to uninstall the old app first (which erases what it learned).

## Limits

- Spam still lands in your SMS inbox; the app silences the notification and logs it. Deleting it from the inbox would require the app to become your default SMS app.
- Google Play does not allow `RECEIVE_SMS` for apps that aren't the default SMS app, so this app is meant for sideloading.
- On some phones, battery savers kill background apps. If silencing stops working, set the app's battery usage to **Unrestricted**.

## Tests

`./gradlew test` runs `SpamEngineTest`, which trains on the seed set and checks a held-out set of Hebrew/English messages (`src/test/resources/holdout.tsv`).

## Make it smarter

Add lines to `app/src/main/assets/seed.tsv` (`spam<TAB>text` or `ham<TAB>text`), then tap **Reset model** in the app to retrain from the new seed set. Real spam you've received is the best training data.

## iPhone version

The `ios/` folder has the iPhone app: a SwiftUI app plus an SMS filter extension (Apple's IdentityLookup message filter). It uses a Swift copy of the same engine, tested on the same data. GitHub builds an unsigned `.ipa` on every push (see Releases); install it with Sideloadly or AltStore.

iOS is stricter than Android: the filter only sees SMS from numbers that aren't in your contacts, and it can't keep memory between messages. So the bombing protection is mainly a manual **shield** you switch on in the app.
