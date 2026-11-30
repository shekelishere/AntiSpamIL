# Anti-Spam IL

An Android app that catches Israeli spam SMS and silences them. It checks each incoming SMS with Israel-specific rules and a small on-device learning model, then removes the spam notification so your phone doesn't buzz. Everything runs offline on the phone.

## What it catches

- Ads that start with **פרסומת** or include **להסרה / הסר**
- Fake Israel Post / customs / delivery-fee payment links
- "Your account/card is blocked, verify here" phishing
- Loans (ללא בדיקת BDI, מוגבלים), gambling, crypto/investment groups, "work from home" scams
- "זכית!" prizes, shortened links (bit.ly, cutt.ly, did.li…), sketchy domains (.xyz, .top, .click…)
- Tricks like `ה.ל.ו.ו.א.ה`, spaced-out letters, niqqud and invisible characters

It never flags verification codes (קוד אימות), and by default trusts your contacts.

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

## Limits

- Spam still lands in your SMS inbox; the app silences the notification and logs it. Deleting it from the inbox would require the app to become your default SMS app.
- Google Play does not allow `RECEIVE_SMS` for apps that aren't the default SMS app, so this app is meant for sideloading.
- On some phones, battery savers kill background apps. If silencing stops working, set the app's battery usage to **Unrestricted**.

## Tests

`./gradlew test` runs `SpamEngineTest`, which trains on the seed set and checks a held-out set of Hebrew/English messages (`src/test/resources/holdout.tsv`).

## Make it smarter

Add lines to `app/src/main/assets/seed.tsv` (`spam<TAB>text` or `ham<TAB>text`), then tap **Reset model** in the app to retrain from the new seed set. Real spam you've received is the best training data.
