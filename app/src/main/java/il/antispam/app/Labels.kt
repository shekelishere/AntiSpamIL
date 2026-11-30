package il.antispam.app

import androidx.annotation.StringRes
import il.antispam.R
import il.antispam.engine.Reason

@StringRes
fun reasonLabel(r: Reason): Int = when (r) {
    Reason.AD_LABEL -> R.string.reason_ad_label
    Reason.REMOVAL_TEXT -> R.string.reason_removal
    Reason.SHORT_LINK -> R.string.reason_short_link
    Reason.SUSPICIOUS_DOMAIN -> R.string.reason_bad_domain
    Reason.HAS_LINK -> R.string.reason_has_link
    Reason.LINK_FROM_STRANGER -> R.string.reason_link_stranger
    Reason.WHATSAPP_GROUP -> R.string.reason_group_invite
    Reason.LOAN -> R.string.reason_loan
    Reason.JOB_SCAM -> R.string.reason_job
    Reason.GAMBLING -> R.string.reason_gambling
    Reason.INVESTMENT -> R.string.reason_investment
    Reason.PARCEL_SCAM -> R.string.reason_parcel
    Reason.PRIZE -> R.string.reason_prize
    Reason.PHISHING -> R.string.reason_phishing
    Reason.URGENCY -> R.string.reason_urgency
    Reason.OBFUSCATED -> R.string.reason_obfuscated
    Reason.BRAND_IMPERSONATION -> R.string.reason_brand
    Reason.CODE_THEFT -> R.string.reason_code_theft
    Reason.BILL_SCAM -> R.string.reason_bill
    Reason.OFFICIAL_LINK -> R.string.reason_official_link
    Reason.UNKNOWN_SENDER -> R.string.reason_unknown_sender
    Reason.INTERNATIONAL_SENDER -> R.string.reason_foreign
    Reason.VERIFICATION_CODE -> R.string.reason_otp
    Reason.CONVERSATIONAL -> R.string.reason_personal
    Reason.MODEL_SPAM -> R.string.reason_model_spam
    Reason.MODEL_HAM -> R.string.reason_model_ham
    Reason.BLOCKED_SENDER -> R.string.reason_blocked_sender
    Reason.BLOCKED_KEYWORD -> R.string.reason_blocked_word
    Reason.ALLOWED_SENDER -> R.string.reason_allowed_sender
    Reason.CONTACT -> R.string.reason_contact
    Reason.FLOOD -> R.string.reason_flood
}
