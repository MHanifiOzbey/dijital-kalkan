package com.dijitalkalkan.sms

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import androidx.work.Data
import androidx.work.OneTimeWorkRequest
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters

class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        val sender = messages.firstOrNull()?.displayOriginatingAddress ?: "Bilinmeyen"
        val fullBody = messages.joinToString(separator = "") { it.messageBody.orEmpty() }.trim()
        if (fullBody.isEmpty()) return

        val inputData = Data.Builder()
            .putString("sender", sender)
            .putString("message", fullBody)
            .build()

        val work = OneTimeWorkRequest.Builder(SmsAnalyzeWorker::class.java)
            .setInputData(inputData)
            .build()

        WorkManager.getInstance(context.applicationContext).enqueue(work)
    }
}

class SmsAnalyzeWorker(
    appContext: Context,
    params: WorkerParameters
) : Worker(appContext, params) {

    override fun doWork(): Result {
        val sender = inputData.getString("sender") ?: "Bilinmeyen"
        val message = inputData.getString("message") ?: return Result.success()
        AnalyzerEngine.analyzeAndSave(applicationContext, sender, message, showNotification = true)
        return Result.success()
    }
}