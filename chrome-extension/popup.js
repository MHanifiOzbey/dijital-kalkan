const $ = (id) => document.getElementById(id);
const scanButton = $('scan-button');

function inspectUrl(item) {
  return ScamDetectorAnalyzer.analyzeLink(item);
}

function setStatus(message) { $('status').textContent = message; }

function levelRank(level) {
  return ({ safe: 0, review: 1, suspicious: 2, danger: 3 })[level] ?? 1;
}

function renderResults(links, backendResults = []) {
  const remoteBySource = new Map(backendResults.map(result => [result.sourceIndex, result]));
  const analyzed = links.map((item, index) => {
    const local = inspectUrl(item);
    const remote = remoteBySource.get(index);
    const remoteLevel = remote?.level || null;
    const finalLevel = remoteLevel && levelRank(remoteLevel) > levelRank(local.level) ? remoteLevel : local.level;
    const findings = [...local.findings];
    if (remote?.inspectionFindings?.length) findings.push(...remote.inspectionFindings);
    if (remote?.reason && remote.level !== 'safe') findings.push(`DeepSeek: ${remote.reason}`);
    if (remote?.scanStatus === 'inconclusive') findings.push('Uzak tarayıcı sayfayı tam inceleyemedi; bu bağlantı güvenli kabul edilmemeli.');
    return {
      ...item,
      analysis: { ...local, level: finalLevel, findings: [...new Set(findings)] },
      remote,
      sourceIndex: index
    };
  });

  const flagged = analyzed.filter(item => item.analysis.level !== 'safe');
  const review = flagged.filter(item => item.analysis.level === 'review').length;
  const suspicious = flagged.filter(item => item.analysis.level === 'suspicious').length;
  const danger = flagged.filter(item => item.analysis.level === 'danger').length;
  const deepScanned = backendResults.filter(result => result.scanStatus === 'scanned').length;

  $('total-count').textContent = analyzed.length;
  $('flagged-count').textContent = flagged.length;
  $('safe-count').textContent = analyzed.length - flagged.length;
  $('review-count').textContent = review;
  $('suspicious-count').textContent = suspicious;
  $('danger-count').textContent = danger;
  $('deep-count').textContent = deepScanned;
  $('summary').classList.remove('hidden');
  $('results-section').classList.toggle('hidden', flagged.length === 0);
  $('empty-state').classList.toggle('hidden', flagged.length !== 0);

  const container = $('results');
  container.replaceChildren();
  flagged.sort((a, b) => levelRank(b.analysis.level) - levelRank(a.analysis.level) || b.analysis.score - a.analysis.score);

  for (const item of flagged) {
    const card = document.createElement('article');
    card.className = `result ${item.analysis.level === 'danger' ? 'danger' : item.analysis.level === 'suspicious' ? 'suspicious' : 'review'}`;
    const top = document.createElement('div');
    top.className = 'result-top';
    const host = document.createElement('div');
    host.className = 'result-host';
    host.textContent = item.url;
    host.title = item.url;
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = item.analysis.level === 'danger' ? 'YÜKSEK RİSK'
      : item.analysis.level === 'suspicious' ? 'ŞÜPHELİ' : 'İNCELE';
    top.append(host, badge);
    const reason = document.createElement('p');
    reason.className = 'reason';
    reason.textContent = item.analysis.findings.length ? item.analysis.findings.join(' ') : 'Ek inceleme gerekiyor; yeterli kanıt elde edilemedi.';
    card.append(top, reason);

    if (item.remote?.finalUrl && item.remote.finalUrl !== item.url) {
      const final = document.createElement('div');
      final.className = 'result-url';
      final.textContent = `Son açılan adres: ${item.remote.finalUrl}`;
      card.append(final);
    }
    if (item.remote?.scanStatus === 'scanned') {
      const scanInfo = document.createElement('div');
      scanInfo.className = 'result-meta';
      scanInfo.textContent = `Playwright incelemesi: tamamlandı · HTTP ${item.remote.httpStatus ?? 'bilinmiyor'} · ${item.remote.redirectCount || 0} yönlendirme`;
      card.append(scanInfo);
    }
    container.append(card);
  }

  return { total: analyzed.length, flagged: flagged.length, review, suspicious, danger, deepScanned };
}

async function scanCurrentTab() {
  scanButton.disabled = true;
  scanButton.textContent = '⏳ Sayfa bağlantıları inceleniyor…';
  $('summary').classList.add('hidden');
  $('results-section').classList.add('hidden');
  $('empty-state').classList.add('hidden');
  $('deep-count').textContent = '0';

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab?.id || !/^https?:\/\//i.test(tab.url || '')) {
      throw new Error('Bu sayfa taranamıyor. Normal bir HTTP/HTTPS sitesi açıp tekrar dene.');
    }
    $('page-title').textContent = tab.title || 'Açık sayfa';
    $('page-host').textContent = new URL(tab.url).hostname;

    let response;
    try {
      response = await chrome.tabs.sendMessage(tab.id, { type: 'SCAM_DETECTOR_SCAN_LINKS' });
    } catch {
      throw new Error('Sayfa bağlantıları okunamadı. Sekmeyi yenileyip eklentiyi tekrar çalıştır.');
    }
    const links = Array.isArray(response?.links) ? response.links : [];
    if (!links.length) {
      $('summary').classList.remove('hidden');
      $('total-count').textContent = '0';
      $('safe-count').textContent = '0';
      $('review-count').textContent = '0';
      $('suspicious-count').textContent = '0';
      $('danger-count').textContent = '0';
      $('empty-state').classList.remove('hidden');
      $('empty-state').textContent = 'Bu sayfada taranabilecek HTTP/HTTPS bağlantısı bulunamadı.';
      setStatus('Tarama tamamlandı.');
      return;
    }

    const locallyAnalyzed = links.map(item => ({ ...item, analysis: inspectUrl(item) }));
    const candidates = ScamDetectorSelection.selectDeepScanCandidates(locallyAnalyzed, 4);
    const pageInfo = { host: new URL(tab.url).hostname, title: tab.title || '' };
    let backendResults = [];
    let backendStatus = '';

    if (!candidates.length) {
      backendStatus = 'Gizli oturum/erişim parametresi içerebilecek URL’ler gizlilik nedeniyle sunucuya gönderilmedi.';
    } else {
      setStatus(`${links.length} bağlantı yerel olarak kontrol edildi. ${candidates.length} farklı bağlantı Playwright ile açılıp incelenmek üzere gönderiliyor…`);
      scanButton.textContent = '⏳ Uzak tarayıcı ve DeepSeek çalışıyor…';
      try {
        const remote = await ScamDetectorBackend.inspectCandidates(candidates, pageInfo);
        backendResults = remote.results;
        backendStatus = `${remote.scanned}/${candidates.length} bağlantı Playwright ile incelendi; ${remote.deepSeekAnalyzed}/${remote.results.length} sonuç DeepSeek tarafından değerlendirildi.`;
        if (remote.warning) backendStatus += ` ${remote.warning}`;
        if (remote.skipped) backendStatus += ` ${remote.skipped} bağlantı bu tarama turuna alınmadı.`;
      } catch (error) {
        backendStatus = `Uzak analiz tamamlanamadı: ${error.message}. Yerel ön analiz sonuçları gösteriliyor.`;
      }
    }

    const summary = renderResults(links, backendResults);
    $('deep-count').textContent = summary.deepScanned;
    if (response.truncated) backendStatus += ' Sayfa bağlantı sayısı 2500 sınırı nedeniyle kısaltıldı.';
    if (backendStatus) setStatus(`${links.length} bağlantı yerel olarak tarandı. ${backendStatus}`);
    if (!backendResults.length && !backendStatus) setStatus(`${links.length} bağlantı yerel ön kontrolden geçti; uzak analiz sonucu alınamadı.`);
  } catch (error) {
    setStatus(error.message || 'Tarama sırasında bir hata oluştu.');
  } finally {
    scanButton.disabled = false;
    scanButton.textContent = '🔍 Sayfadaki linkleri tara';
  }
}

scanButton.addEventListener('click', scanCurrentTab);

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url && /^https?:\/\//i.test(tab.url)) {
    $('page-title').textContent = tab.title || 'Açık sayfa';
    try { $('page-host').textContent = new URL(tab.url).hostname; } catch { /* ignore */ }
  } else {
    $('page-title').textContent = 'Bu sayfa desteklenmiyor';
    $('page-host').textContent = 'HTTP/HTTPS bir site açın.';
  }
})();
