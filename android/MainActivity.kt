package com.dijitalkalkan.sms

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    private lateinit var permissionStatusText: TextView
    private lateinit var urlInput: EditText
    private lateinit var testInput: EditText
    private lateinit var testButton: Button
    private lateinit var historyContainer: LinearLayout

    private val historyUpdateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            renderHistory()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0b1120"))
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(24))
        }
        scroll.addView(root)

        // Başlık
        root.addView(TextView(this).apply {
            text = "🛡️ Scam Detector SMS"
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#f8fafc"))
        })

        root.addView(TextView(this).apply {
            text = "Gelen SMS'leri arka planda yakalar, Sandbox + DeepSeek ile analiz edip bildirim gösterir."
            textSize = 13f
            setTextColor(Color.parseColor("#94a3b8"))
            setPadding(0, dp(4), 0, dp(14))
        })

        // İzin Kartı
        val permCard = makeCard()
        permissionStatusText = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#e2e8f0"))
        }
        permCard.addView(permissionStatusText)

        val permBtn = makeButton("🔐 SMS ve Bildirim İzinlerini Ver", "#38bdf8", "#0b1120") {
            requestRequiredPermissions()
        }
        permCard.addView(permBtn, marginTop(10))

        permCard.addView(TextView(this).apply {
            text = "Not: Android 13+ cihazlarda izin kapalı görünürse Uygulama Bilgisi > Sağ üst (⋮) > Kısıtlı ayarlara izin ver adımını açın."
            textSize = 11.5f
            setTextColor(Color.parseColor("#94a3b8"))
            setPadding(0, dp(8), 0, 0)
        })
        root.addView(permCard, marginBottom(12))

        // API Adresi Kartı
        val urlCard = makeCard()
        urlCard.addView(TextView(this).apply {
            text = "🌐 Canlı Vercel API Adresi"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#38bdf8"))
        })

        urlInput = EditText(this).apply {
            setText(AnalyzerEngine.getVercelUrl(this@MainActivity))
            hint = "https://scam-detector-maun.vercel.app"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#64748b"))
            textSize = 13f
            background = makeRoundedBox("#1e293b", "#334155", 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            isSingleLine = true
        }
        urlCard.addView(urlInput, marginTop(8))

        val saveUrlBtn = makeButton("Adresi Kaydet", "#1e293b", "#f8fafc") {
            AnalyzerEngine.setVercelUrl(this, urlInput.text.toString())
            Toast.makeText(this, "API adresi kaydedildi", Toast.LENGTH_SHORT).show()
        }
        urlCard.addView(saveUrlBtn, marginTop(8))
        root.addView(urlCard, marginBottom(12))

        // Manuel Test Kartı
        val testCard = makeCard()
        testCard.addView(TextView(this).apply {
            text = "🧪 Hızlı Manuel Test"
            textSize = 13.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#38bdf8"))
        })

        testInput = EditText(this).apply {
            hint = "Test etmek istediğin SMS veya linki buraya yaz..."
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#64748b"))
            textSize = 13f
            background = makeRoundedBox("#1e293b", "#334155", 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            minLines = 2
        }
        testCard.addView(testInput, marginTop(8))

        testButton = makeButton("🧪 Sandbox & AI ile Test Et", "#6366f1", "#ffffff") {
            val sample = testInput.text.toString().trim()
            if (sample.isEmpty()) {
                Toast.makeText(this, "Önce bir test mesajı yaz", Toast.LENGTH_SHORT).show()
                return@makeButton
            }
            testButton.isEnabled = false
            testButton.text = "⏳ Analiz ediliyor..."
            Thread {
                AnalyzerEngine.analyzeAndSave(this, "Manuel Test", sample, showNotification = true)
                runOnUiThread {
                    testButton.isEnabled = true
                    testButton.text = "🧪 Sandbox & AI ile Test Et"
                    renderHistory()
                }
            }.start()
        }
        testCard.addView(testButton, marginTop(8))
        root.addView(testCard, marginBottom(16))

        // Geçmiş Başlığı
        val historyHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        historyHeader.addView(TextView(this).apply {
            text = "📥 Son Analiz Edilen SMS'ler"
            textSize = 15f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#f8fafc"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        })
        historyHeader.addView(makeButton("Temizle", "#1e293b", "#94a3b8") {
            AnalyzerEngine.clearHistory(this)
            renderHistory()
        })
        root.addView(historyHeader, marginBottom(10))

        historyContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(historyContainer)

        setContentView(scroll)
        updatePermissionStatus()
        renderHistory()
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(AnalyzerEngine.ACTION_HISTORY_UPDATED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(historyUpdateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(historyUpdateReceiver, filter)
        }
    }

    override fun onStop() {
        super.onStop()
        try {
            unregisterReceiver(historyUpdateReceiver)
        } catch (_: Exception) {
        }
    }

    override fun onResume() {
        super.onResume()
        updatePermissionStatus()
        renderHistory()
    }

    private fun requestRequiredPermissions() {
        val needed = mutableListOf<String>()
        if (checkSelfPermission(Manifest.permission.RECEIVE_SMS) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.RECEIVE_SMS)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (needed.isEmpty()) {
            Toast.makeText(this, "Tüm izinler zaten açık", Toast.LENGTH_SHORT).show()
        } else {
            requestPermissions(needed.toTypedArray(), 101)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        updatePermissionStatus()
    }

    private fun updatePermissionStatus() {
        val smsOk = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
        val notifOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else true

        val smsStr = if (smsOk) "✅ Açık" else "❌ Kapalı"
        val notifStr = if (notifOk) "✅ Açık" else "❌ Kapalı"
        permissionStatusText.text = "SMS Yakalama İzni: $smsStr\nBildirim İzni: $notifStr"
    }

    private fun renderHistory() {
        historyContainer.removeAllViews()
        val items = AnalyzerEngine.getHistory(this)

        if (items.isEmpty()) {
            historyContainer.addView(TextView(this).apply {
                text = "Henüz analiz edilen SMS yok. İzinleri verdikten sonra kendine bir SMS gönder veya yukarıdan test et."
                textSize = 13f
                setTextColor(Color.parseColor("#94a3b8"))
                background = makeRoundedBox("#151e32", "#1e293b", 12)
                setPadding(dp(14), dp(14), dp(14), dp(14))
            })
            return
        }

        for (item in items) {
            val card = makeCard()

            val (bgHex, fgHex) = when (item.level) {
                "safe" -> "#34d399" to "#052e16"
                "danger" -> "#ef4444" to "#ffffff"
                else -> "#fb923c" to "#1c1917"
            }

            // Renkli Karar Bandı
            card.addView(TextView(this).apply {
                text = item.label
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor(fgHex))
                gravity = Gravity.CENTER
                background = makeRoundedBox(bgHex, bgHex, 10)
                setPadding(dp(12), dp(9), dp(12), dp(9))
            })

            // Gönderen ve Saat
            card.addView(TextView(this).apply {
                text = "${item.sender}  •  ${item.time}"
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#38bdf8"))
                setPadding(0, dp(10), 0, dp(4))
            })

            // Orijinal SMS
            card.addView(TextView(this).apply {
                text = item.message
                textSize = 12.5f
                setTextColor(Color.parseColor("#94a3b8"))
                setPadding(0, 0, 0, dp(8))
            })

            // Kısa Açıklama
            card.addView(TextView(this).apply {
                text = item.explanation
                textSize = 13f
                setTextColor(Color.parseColor("#f1f5f9"))
                background = makeRoundedBox("#0f172a", "#334155", 10)
                setPadding(dp(10), dp(10), dp(10), dp(10))
            })

            historyContainer.addView(card, marginBottom(12))
        }
    }

    private fun makeCard(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = makeRoundedBox("#151e32", "#1e293b", 14)
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
    }

    private fun makeButton(label: String, bgHex: String, fgHex: String, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 13f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor(fgHex))
            background = makeRoundedBox(bgHex, bgHex, 10)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            setOnClickListener { onClick() }
        }
    }

    private fun makeRoundedBox(fillHex: String, strokeHex: String, radiusDp: Int): GradientDrawable {
        return GradientDrawable().apply {
            setColor(Color.parseColor(fillHex))
            setStroke(dp(1), Color.parseColor(strokeHex))
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun marginTop(topDp: Int) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { topMargin = dp(topDp) }

    private fun marginBottom(bottomDp: Int) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply { bottomMargin = dp(bottomDp) }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}