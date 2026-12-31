package com.dijitalkalkan.sms

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class Verdict(
    val level: String,
    val label: String,
    val explanation: String
)

data class HistoryItem(
    val sender: String,
    val message: String,
    val level: String,
    val label: String,
    val explanation: String,
    val time: String
)

object AnalyzerEngine {
    const val ACTION_HISTORY_UPDATED = "com.dijitalkalkan.sms.HISTORY_UPDATED"

    private const val PREFS_NAME = "scam_detector_prefs"
    private const val KEY_VERCEL_URL = "vercel_url"
    private const val KEY_HISTORY = "history_json"

    private const val DEFAULT_VERCEL_URL = "https://scam-detector-maun.vercel.app"
    private const val RENDER_SCANNER_URL = "https://scam-detector-scanner.onrender.com/api/scan"

    private const val CHANNEL_ALERTS = "sms_security_alerts"
    private const val CHANNEL_PROGRESS = "sms_security_progress"

    private val URL_REGEX = Regex("""(?i)(https?://[^\s]+|www\.[^\s]+)""")
    private val CODE_REGEX = Regex("""\b\d{4,8}\b""")

    private const val SHORT_FORMAT_PROMPT =
        " Yanıtın ilk satırına SADECE şu etiketlerden birini yaz: [GÜVENLİ], [ŞÜPHELİ] veya [YÜKSEK RİSK]. " +
        "Hemen alt satırda kullanıcı için en fazla 3 kısa ve net cümleyle gerekçe ve önerini yaz; uzun listeler ve başlıklar kullanma."

    fun getVercelUrl(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_VERCEL_URL, DEFAULT_VERCEL_URL) ?: DEFAULT_VERCEL_URL
    }

    fun setVercelUrl(context: Context, url: String) {
        val cleaned = url.trim().trimEnd('/')
        if (cleaned.isNotEmpty()) {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_VERCEL_URL, cleaned)
                .apply()
        }
    }

    fun extractFirstLink(text: String): String? {
        val match = URL_REGEX.find(text)?.value ?: return null
        var cleaned = match.trim().trimEnd('.', ',', '!', '?', ';', ':', ')', ']', '}', '\'', '"', '”', '’')
        if (cleaned.lowercase(Locale.US).startsWith("www.")) {
            cleaned = "https://$cleaned"
        }
        return cleaned
    }

    private fun isSafeOtpMessage(text: String): Boolean {
        if (extractFirstLink(text) != null) return false
        if (!CODE_REGEX.containsMatchIn(text)) return false

        val lower = text.lowercase(Locale("tr", "TR"))
        val threatWords = listOf(
            "savcı", "polis", "jandarma", "icra", "örgüt", "terör",
            "iban", "bloke", "askıya", "ceza", "dava", "tutuklama", "tıkla"
        )
        if (threatWords.any { lower.contains(it) }) return false

        val otpWords = listOf(
            "doğrulama kodu", "onay kodu", "tek kullanımlık", "3d secure",
            "giriş kodu", "doğrulama şifreniz", "onay şifreniz", "otp"
        )
        return otpWords.any { lower.contains(it) }
    }

    private fun scanWithRender(scanUrl: String): JSONObject? {
        return try {
            val conn = (URL(RENDER_SCANNER_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 60_000
                readTimeout = 70_000
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            }
            val payload = JSONObject().put("url", scanUrl).toString()
            OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload) }

            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.let {
                BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { r -> r.readText() }
            }.orEmpty()
            conn.disconnect()

            if (status in 200..299 && body.isNotBlank()) JSONObject(body) else null
        } catch (_: Exception) {
            null
        }
    }

    private fun askVercelAi(
        baseUrl: String,
        messageText: String,
        selectedLink: String?,
        scanResult: JSONObject?
    ): String {
        val endpoint = "${baseUrl.trimEnd('/')}/api/gemini"
        val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 30_000
            readTimeout = 50_000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        }

        val payload = JSONObject().apply {
            put("messageText", messageText)
            put("selectedLink", selectedLink ?: JSONObject.NULL)
            put(
                "question",
                "Bu SMS mesajı güvenli mi, dolandırıcılık riski nedir?$SHORT_FORMAT_PROMPT"
            )
            put("scanResult", scanResult ?: JSONObject.NULL)
        }

        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(payload.toString()) }

        val status = conn.responseCode
        val stream = if (status in 200..299) conn.inputStream else conn.errorStream
        val body = stream?.let {
            BufferedReader(InputStreamReader(it, Charsets.UTF_8)).use { r -> r.readText() }
        }.orEmpty()
        conn.disconnect()

        val json = try { JSONObject(body) } catch (_: Exception) { JSONObject() }
        if (status !in 200..299) {
            val err = json.optString("error", "HTTP $status hatası")
            throw IllegalStateException(err)
        }
        val answer = json.optString("answer", "").trim()
        if (answer.isEmpty()) throw IllegalStateException("Sunucu boş yanıt döndürdü")
        return answer
    }

    fun parseVerdict(rawText: String): Verdict {
        val text = rawText.trim()
        val tagRegex = Regex("""^\s*\*{0,2}\[([^\]]+)]\*{0,2}\s*""")
        val match = tagRegex.find(text)

        if (match != null) {
            val tag = match.groupValues[1].uppercase(Locale("tr", "TR")).trim()
            val clean = text.removeRange(match.range).trim().ifEmpty { text }
            return when {
                (tag.contains("GÜVENLİ") && !tag.contains("DEĞİL")) || tag.contains("DÜŞÜK RİSK") ->
                    Verdict("safe", "✅ GÜVENLİ", clean)
                tag.contains("YÜKSEK") || tag.contains("TEHLİKE") ->
                    Verdict("danger", "🚨 YÜKSEK RİSK", clean)
                else ->
                    Verdict("warn", "⚠️ ŞÜPHELİ / RİSKLİ", clean)
            }
        }

        val lower = text.lowercase(Locale("tr", "TR"))
        return when {
            lower.contains("yüksek risk") || lower.contains("tehlikeli") || lower.contains("güvenli değil") ->
                Verdict("danger", "🚨 YÜKSEK RİSK", text)
            lower.contains("düşük risk") || (lower.contains("güvenli") && !lower.contains("şüpheli")) ->
                Verdict("safe", "✅ GÜVENLİ", text)
            else ->
                Verdict("warn", "⚠️ ŞÜPHELİ / RİSKLİ", text)
        }
    }

    fun analyzeAndSave(
        context: Context,
        sender: String,
        message: String,
        showNotification: Boolean = true
    ): HistoryItem {
        ensureChannels(context)
        val now = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date())

        if (isSafeOtpMessage(message)) {
            val item = HistoryItem(
                sender = sender,
                message = message,
                level = "safe",
                label = "🔒 DOĞRULAMA KODU (ATLANDI)",
                explanation = "Gizlilik için tek kullanımlık doğrulama kodu sunucuya gönderilmedi.",
                time = now
            )
            saveHistoryItem(context, item)
            notifyUiUpdated(context)
            return item
        }

        val progressId = (System.currentTimeMillis() % 10000).toInt() + 2000
        if (showNotification) {
            showProgressNotification(context, progressId, sender)
        }

        val link = extractFirstLink(message)
        val scanResult = if (link != null) scanWithRender(link) else null

        val verdict = try {
            val aiAnswer = askVercelAi(getVercelUrl(context), message, link, scanResult)
            parseVerdict(aiAnswer)
        } catch (e: Exception) {
            Verdict(
                level = "warn",
                label = "⚠️ ANALİZ TAMAMLANAMADI",
                explanation = "Sunucuya ulaşılamadı (${e.message ?: "Bilinmeyen hata"}). API adresini ve internet bağlantısını kontrol et."
            )
        }

        val item = HistoryItem(
            sender = sender,
            message = message,
            level = verdict.level,
            label = verdict.label,
            explanation = verdict.explanation,
            time = now
        )
        saveHistoryItem(context, item)
        notifyUiUpdated(context)

        if (showNotification) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.cancel(progressId)
            showResultNotification(context, item)
        }

        return item
    }

    private fun saveHistoryItem(context: Context, item: HistoryItem) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = try {
            JSONArray(prefs.getString(KEY_HISTORY, "[]"))
        } catch (_: Exception) {
            JSONArray()
        }

        val updated = JSONArray()
        updated.put(
            JSONObject().apply {
                put("sender", item.sender)
                put("message", item.message)
                put("level", item.level)
                put("label", item.label)
                put("explanation", item.explanation)
                put("time", item.time)
            }
        )

        val maxCount = minOf(existing.length(), 19)
        for (i in 0 until maxCount) {
            updated.put(existing.getJSONObject(i))
        }

        prefs.edit().putString(KEY_HISTORY, updated.toString()).apply()
    }

    fun getHistory(context: Context): List<HistoryItem> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val array = try {
            JSONArray(prefs.getString(KEY_HISTORY, "[]"))
        } catch (_: Exception) {
            JSONArray()
        }

        val list = mutableListOf<HistoryItem>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            list.add(
                HistoryItem(
                    sender = obj.optString("sender", "Bilinmeyen"),
                    message = obj.optString("message", ""),
                    level = obj.optString("level", "warn"),
                    label = obj.optString("label", "⚠️ ŞÜPHELİ"),
                    explanation = obj.optString("explanation", ""),
                    time = obj.optString("time", "")
                )
            )
        }
        return list
    }

    fun clearHistory(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_HISTORY)
            .apply()
        notifyUiUpdated(context)
    }

    private fun notifyUiUpdated(context: Context) {
        val intent = Intent(ACTION_HISTORY_UPDATED).setPackage(context.packageName)
        context.sendBroadcast(intent)
    }

    private fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "SMS Güvenlik Uyarıları",
            NotificationManager.IMPORTANCE_HIGH
        )
        val progressChannel = NotificationChannel(
            CHANNEL_PROGRESS,
            "SMS Analiz Durumu",
            NotificationManager.IMPORTANCE_LOW
        )
        nm.createNotificationChannel(alertChannel)
        nm.createNotificationChannel(progressChannel)
    }

    private fun showProgressNotification(context: Context, id: Int, sender: String) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val notif = Notification.Builder(context, CHANNEL_PROGRESS)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("Scam Detector inceliyor...")
            .setContentText("$sender adresinden gelen SMS analiz ediliyor")
            .setOngoing(true)
            .build()
        nm.notify(id, notif)
    }

    private fun showResultNotification(context: Context, item: HistoryItem) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pi = PendingIntent.getActivity(
            context,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val icon = if (item.level == "safe") {
            android.R.drawable.ic_dialog_info
        } else {
            android.R.drawable.ic_dialog_alert
        }

        val notif = Notification.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(icon)
            .setContentTitle("${item.label} • ${item.sender}")
            .setContentText(item.explanation)
            .setStyle(Notification.BigTextStyle().bigText(item.explanation))
            .setContentIntent(pi)
            .setAutoCancel(true)
            .build()

        val id = (System.currentTimeMillis() % 100000).toInt()
        nm.notify(id, notif)
    }
}