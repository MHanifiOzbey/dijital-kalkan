const $ = (id) => document.getElementById(id);
const scanButton = $("scan-button");

function inspectUrl(item) {
  return ScamDetectorAnalyzer.analyzeLink(item);
}

function setStatus(message) { $("status").textContent = message; }

function renderResults(links, backendResults = []) {
  const backendByIndex = new Map(backendResults.map(result => [result.index, result]));
  const analyzed = links.map((item, index) => {
    const local = inspectUrl(item);
    const remote = backendByIndex.get(index);
    const rank = { safe: 0, review: 1, suspicious: 2, danger: 3 };
    const level = remote && rank[remote.level] > rank[local.level] ? remote.level : local.level;
    const findings = [...local.findings];
    if (remote?.reason && remote.level !== 'safe') findings.push(`DeepSeek: ${remote.reason}`);
    return { ...item, analysis: { ...local, level, findings: [...new Set(findings)] }, remoteLevel: remote?.level || null };
  });
  const flagged = analyzed.filter(item => item.analysis.level !== "safe");
  const review = analyzed.filter(item => item.analysis.level === "review").length;
  const danger = analyzed.filter(item => item.analysis.level === "danger").length;
  const suspicious = analyzed.filter(item => item.analysis.level === "suspicious" || item.analysis.level === "review").length;

  $("total-count").textContent = analyzed.length;
  $("safe-count").textContent = analyzed.length - flagged.length;
  $("suspicious-count").textContent = suspicious;
  $("danger-count").textContent = danger;
  $("flagged-count").textContent = flagged.length;
  $("summary").classList.remove("hidden");
  $("results-section").classList.toggle("hidden", flagged.length === 0);
  $("empty-state").classList.toggle("hidden", flagged.length !== 0);

  const container = $("results");
  container.replaceChildren();
  flagged.sort((a, b) => b.analysis.score - a.analysis.score);

  for (const item of flagged) {
    const card = document.createElement("article");
    card.className = `result ${item.analysis.level === "danger" ? "danger" : ""}`;
    const top = document.createElement("div");
    top.className = "result-top";
    const host = document.createElement("div");
    host.className = "result-host";
    host.textContent = item.url;
    host.title = item.url;
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = item.analysis.level === "danger" ? "YÜKSEK RİSK" : "ŞÜPHELİ";
    top.append(host, badge);
    const reason = document.createElement("p");
    reason.className = "reason";
    reason.textContent = item.analysis.findings.join(" ");
    card.append(top, reason);
    container.append(card);
  }

  setStatus(`${analyzed.length} benzersiz bağlantı yerel olarak kontrol edildi; ${flagged.length} bağlantı dikkat gerektiriyor${review ? ` (${review} ek inceleme)` : ""}.`);
}

async function scanCurrentTab() {
  scanButton.disabled = true;
  scanButton.textContent = "⏳ Bağlantılar kontrol ediliyor…";
  $("summary").classList.add("hidden");
  $("results-section").classList.add("hidden");
  $("empty-state").classList.add("hidden");

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !/^https?:\/\//i.test(tab.url || "")) {
      throw new Error("Bu sayfa taranamıyor. Normal bir HTTP/HTTPS sitesi açıp tekrar dene.");
    }
    $("page-title").textContent = tab.title || "Açık sayfa";
    $("page-host").textContent = new URL(tab.url).hostname;

    const response = await chrome.tabs.sendMessage(tab.id, { type: "SCAM_DETECTOR_SCAN_LINKS" });
    const links = response?.links || [];
    if (!links.length) {
      $("summary").classList.remove("hidden");
      $("total-count").textContent = "0";
      $("safe-count").textContent = "0";
      $("suspicious-count").textContent = "0";
      $("danger-count").textContent = "0";
      $("empty-state").classList.remove("hidden");
      $("empty-state").textContent = "Bu sayfada taranabilecek HTTP/HTTPS bağlantısı bulunamadı.";
      setStatus("Tarama tamamlandı.");
    } else {
      const locallyAnalyzed = links.map(item => ({ ...item, analysis: inspectUrl(item) }));
      const candidates = locallyAnalyzed.filter(item => item.analysis.level !== 'safe');
      let remoteResults = [];
      let backendMessage = '';
      if (candidates.length) {
        setStatus(`${links.length} bağlantı yerel olarak kontrol edildi. ${Math.min(candidates.length, 30)} aday DeepSeek'e gönderiliyor…`);
        try {
          const page = { host: new URL(tab.url).hostname, title: tab.title || '' };
          const remote = await ScamDetectorBackend.analyzeCandidates(candidates, page);
          // Sunucu indexleri aday dizisine aittir; ana bağlantı dizisine eşleştir.
          remoteResults = remote.results.map(result => ({ ...result, index: links.findIndex(link => link.url === candidates[result.index]?.url) })).filter(result => result.index >= 0);
          if (remote.skipped) backendMessage = `${remote.skipped} aday, istek başına 30 bağlantı sınırı nedeniyle bu turda DeepSeek'e gönderilmedi.`;
        } catch (error) {
          backendMessage = `Yerel ön analiz tamamlandı. DeepSeek bağlantısı kullanılamadı: ${error.message}`;
        }
      }
      renderResults(links, remoteResults);
      if (backendMessage) setStatus(backendMessage);
      if (!candidates.length) setStatus(`${links.length} bağlantı yerel ön kontrolden geçti. Ek risk sinyali bulunmadığı için DeepSeek'e istek gönderilmedi.`);
    }
  } catch (error) {
    setStatus(error.message || "Tarama sırasında bir hata oluştu.");
  } finally {
    scanButton.disabled = false;
    scanButton.textContent = "🔍 Sayfadaki linkleri tara";
  }
}

scanButton.addEventListener("click", scanCurrentTab);

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url && /^https?:\/\//i.test(tab.url)) {
    $("page-title").textContent = tab.title || "Açık sayfa";
    try { $("page-host").textContent = new URL(tab.url).hostname; } catch { /* ignore */ }
  } else {
    $("page-title").textContent = "Bu sayfa desteklenmiyor";
    $("page-host").textContent = "HTTP/HTTPS bir site açın.";
  }
})();
