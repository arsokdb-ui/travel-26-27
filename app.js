(() => {
  'use strict';

  // ===== КОНСТАНТЫ И СОСТОЯНИЕ =====
  const DB_NAME = 'Travel2627Vault';
  const DB_VERSION = 1;
  const VAULT_VERSION = '2026-12-25-v10';
  const STATE_KEY = 'travel2627_user_state_v1';
  const SYNC_CFG_KEY = 'travel2627_sync_cfg_v1';
  const THEME_KEY = 'travel2627_theme';

  let tripData = null;
  let userState = createDefaultState();
  let selectedDay = null;
  let payFilter = 'pending';
  let docOwnerFilter = 'all';
  let docTypeFilter = 'all';
  let unlockedVaultPass = null;
  let hasEncryptedVault = false;
  let storedDocIds = new Set();

  function createDefaultMedical() {
    return {
      selectedPlan: null,       // null | 'A' | 'B'
      agreedWithDoctor: false,
      recipeReceived: false,
      purchased: false,
      tabletsCount: '',
      startDate: '',
      confirmedScheme: '',
      courseCompleted: false,
      kit: {}
    };
  }

  function createDefaultState() {
    return {
      updatedAt: 0,
      includeUaeTaxi: false,
      cardBalances: {},     // { cardId: { balance, balanceKnown, updatedAt } }
      paidOverrides: {},    // { paymentId: { status, actualAmount, paidDate, note, cardId, amount, title, dueDate, dueLabel, currency } }
      customPayments: [],   // [{ id, title, category, cardId, amount, currency, dueDate, dueLabel, status, note }]
      refunds: [],          // [{ id, title, cardId, amount, currency, createdAt }]
      dayNotes: {},         // { 'YYYY-MM-DD': [{ id, title, details, time }] }
      extraOps: [],         // [{ id, cardId, type: 'expense'|'topup', amount, title, date }]
      tasksDone: {},        // { taskId: true }
      customDocs: [],       // [{ id, title, type, owner, day, meta, mime }]
      medical: createDefaultMedical()
    };
  }

  // ===== INDEXED DB (для PDF, расшифрованных данных и файлов с телефона) =====
  function openDB() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains('kv')) db.createObjectStore('kv');
        if (!db.objectStoreNames.contains('docs')) db.createObjectStore('docs');
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function dbGet(store, key) {
    const db = await openDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, 'readonly');
      const req = tx.objectStore(store).get(key);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function dbSet(store, key, val) {
    const db = await openDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, 'readwrite');
      tx.objectStore(store).put(val, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function dbKeys(store) {
    const db = await openDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, 'readonly');
      const req = tx.objectStore(store).getAllKeys();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  }

  async function dbClear(store) {
    const db = await openDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, 'readwrite');
      tx.objectStore(store).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // ===== КРИПТОГРАФИЯ (AES-256-GCM + PBKDF2) =====
  async function deriveKey(password, saltBytes) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: 150000, hash: 'SHA-256' },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  async function decryptBinaryVault(arrayBuf, password) {
    const bytes = new Uint8Array(arrayBuf);
    const salt = bytes.slice(0, 16);
    const iv = bytes.slice(16, 28);
    const cipher = bytes.slice(28);
    const key = await deriveKey(password, salt);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    const text = new TextDecoder().decode(plainBuf);
    return JSON.parse(text);
  }

  async function decryptVaultEnvelope(envelope, password) {
    const salt = b64ToBytes(envelope.salt);
    const iv = b64ToBytes(envelope.iv);
    const cipher = b64ToBytes(envelope.data);
    const key = await deriveKey(password, salt);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    const text = new TextDecoder().decode(plainBuf);
    return JSON.parse(text);
  }

  async function encryptJson(obj, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveKey(password, salt);
    const plain = new TextEncoder().encode(JSON.stringify(obj));
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
    return {
      v: 1,
      salt: bytesToB64(salt),
      iv: bytesToB64(iv),
      data: bytesToB64(cipher)
    };
  }

  // ===== УТИЛИТЫ =====
  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function linkify(str) {
    return esc(str).replace(
      /(https?:\/\/[^\s<)]+)/g,
      (url) => `<a href="${url}" target="_blank" rel="noopener" style="color:var(--primary);word-break:break-all;">${url}</a>`
    );
  }

  function fmtMoney(amount, currency) {
    const n = Number(amount || 0);
    const abs = Math.abs(n);
    const sign = n < 0 ? '−' : '';
    const formatted = abs.toLocaleString('ru-RU', {
      minimumFractionDigits: currency === 'RUB' ? 0 : 2,
      maximumFractionDigits: 2
    });
    if (currency === 'USD') return `${sign}$${formatted}`;
    if (currency === 'RUB') return `${sign}${formatted} ₽`;
    if (currency === 'EUR') return `${sign}€${formatted}`;
    if (currency === 'INR') return `${sign}₹${formatted}`;
    return `${sign}${formatted} ${currency || ''}`.trim();
  }

  function showToast(msg, duration = 2600) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove('show'), duration);
  }

  function openModal(html) {
    $('modalSheet').innerHTML = html;
    $('modalBackdrop').classList.add('open');
  }

  function closeModal() {
    $('modalBackdrop').classList.remove('open');
  }

  function loadUserState() {
    try {
      const raw = localStorage.getItem(STATE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        userState = {
          ...createDefaultState(),
          ...parsed,
          medical: {
            ...createDefaultMedical(),
            ...(parsed.medical || {}),
            kit: { ...((parsed.medical && parsed.medical.kit) || {}) }
          }
        };
      }
    } catch (_) {}
  }

  function saveUserState(triggerSync = true) {
    userState.updatedAt = Date.now();
    localStorage.setItem(STATE_KEY, JSON.stringify(userState));
    if (triggerSync) syncPushSilent();
  }

  // ===== ФИНАНСОВАЯ МОДЕЛЬ И КАССОВЫЙ ПРОГНОЗ =====
  function getCardState(card) {
    const ov = userState.cardBalances[card.id];
    if (ov) {
      return {
        ...card,
        balance: Number(ov.balance),
        balanceKnown: ov.balanceKnown !== false,
        balanceDate: ov.updatedAt ? `Обновлено ${ov.updatedAt}` : card.balanceDate
      };
    }
    return { ...card };
  }

  function getEffectivePayments() {
    const base = [...tripData.payments, ...(userState.customPayments || [])];
    return base.map((p) => {
      const ov = userState.paidOverrides[p.id];
      if (!ov) return { ...p };
      return {
        ...p,
        title: ov.title != null ? ov.title : p.title,
        cardId: ov.cardId != null ? ov.cardId : p.cardId,
        amount: ov.amount != null ? Number(ov.amount) : p.amount,
        currency: ov.currency != null ? ov.currency : p.currency,
        dueDate: ov.dueDate != null ? ov.dueDate : p.dueDate,
        dueLabel: ov.dueLabel != null ? ov.dueLabel : p.dueLabel,
        status: ov.status || p.status,
        actualAmount: ov.actualAmount != null ? Number(ov.actualAmount) : (ov.amount != null ? Number(ov.amount) : p.amount),
        paidDate: ov.paidDate || p.dueLabel,
        userNote: ov.note || ''
      };
    });
  }

  function computeCardForecast(card) {
    const cs = getCardState(card);
    const payments = getEffectivePayments()
      .filter((p) => {
        if (p.cardId !== card.id || p.status !== 'pending') return false;
        if (p.optionalInForecast && !userState.includeUaeTaxi) return false;
        return true;
      })
      .sort((a, b) => (a.dueDate || '').localeCompare(b.dueDate || ''));

    let running = cs.balance;
    let minRunning = cs.balance;
    let firstShortfall = null;
    let totalUpcoming = 0;

    const ladder = payments.map((p) => {
      totalUpcoming += Number(p.amount || 0);
      running = Math.round((running - Number(p.amount || 0)) * 100) / 100;
      if (running < minRunning) minRunning = running;
      if (running < 0 && !firstShortfall) {
        firstShortfall = {
          payment: p,
          shortBy: Math.abs(running)
        };
      }
      return {
        payment: p,
        after: running
      };
    });

    const totalDeficit = minRunning < 0 ? Math.abs(minRunning) : 0;
    const ops = userState.extraOps.filter((o) => o.cardId === card.id);

    return {
      card: cs,
      ladder,
      totalUpcoming: Math.round(totalUpcoming * 100) / 100,
      endBalance: running,
      totalDeficit: Math.round(totalDeficit * 100) / 100,
      firstShortfall,
      ops
    };
  }

  // ===== ОТРИСОВКА: ВКЛАДКА «ПЛАН» =====
  function pickInitialDay() {
    const todayIso = new Date().toISOString().slice(0, 10);
    const match = tripData.days.find((d) => d.date === todayIso);
    if (match) return match.date;
    const next = tripData.days.find((d) => d.date >= todayIso);
    return next ? next.date : tripData.days[0].date;
  }

  function renderPlan() {
    const q = ($('planSearch').value || '').trim().toLowerCase();
    const strip = $('dayStrip');
    const content = $('planContent');

    strip.innerHTML = tripData.days
      .map(
        (d) => `
      <button class="day-chip ${d.date === selectedDay && !q ? 'active' : ''}" data-date="${d.date}">
        <div class="day-chip-flag">${d.flag}</div>
        <div class="day-chip-date">${esc(d.shortDate)}</div>
        <div class="day-chip-wd">${esc(d.weekday)}</div>
      </button>`
      )
      .join('');

    strip.querySelectorAll('.day-chip').forEach((btn) => {
      btn.addEventListener('click', () => {
        $('planSearch').value = '';
        selectedDay = btn.dataset.date;
        renderPlan();
      });
    });

    if (q) {
      const results = [];
      for (const d of tripData.days) {
        const hayDay = `${d.shortDate} ${d.city}`.toLowerCase();
        const matchedEvents = d.events.filter((ev) =>
          JSON.stringify(ev).toLowerCase().includes(q)
        );
        if (hayDay.includes(q) || matchedEvents.length) {
          results.push({ day: d, events: matchedEvents.length ? matchedEvents : d.events });
        }
      }
      if (!results.length) {
        content.innerHTML = `<div class="card">Ничего не найдено по запросу «${esc(q)}».</div>`;
        return;
      }
      content.innerHTML = results
        .map(
          ({ day, events }) => `
        <div class="section-title">${day.flag} ${esc(day.shortDate)} (${esc(day.weekday)}) — ${esc(day.city)}</div>
        ${events.map(renderEventCard).join('')}`
        )
        .join('');
    } else {
      const day = tripData.days.find((d) => d.date === selectedDay) || tripData.days[0];
      const dayDocs = (day.docIds || [])
        .map((id) => getAllDocs().find((doc) => doc.id === id))
        .filter(Boolean);
      const customNotes = (userState.dayNotes && userState.dayNotes[day.date]) || [];

      content.innerHTML = `
        <div class="day-banner">
          <div>
            <h2>${day.flag} ${esc(day.shortDate)}, ${esc(day.weekday)} — ${esc(day.city)}</h2>
            <div class="day-banner-sub">Часовой пояс: ${esc(day.tz)}</div>
          </div>
          <button class="btn btn-sm btn-primary" data-add-day-note="${esc(day.date)}">+ Изменение</button>
        </div>
        ${customNotes
          .map(
            (n) => `
          <div class="card card-warn">
            <div class="event-top">
              <span class="event-badge">⚡ Изменение в пути</span>
              <button class="btn btn-sm" data-del-day-note="${esc(day.date)}" data-note-id="${esc(n.id)}" title="Удалить">✕</button>
            </div>
            <div class="event-title">${esc(n.title)}</div>
            ${n.time ? `<div class="event-meta">Время: <strong>${esc(n.time)}</strong></div>` : ''}
            ${n.details ? `<div class="event-meta">${esc(n.details)}</div>` : ''}
          </div>`
          )
          .join('')}
        ${day.events.map(renderEventCard).join('')}
        ${
          dayDocs.length
            ? `<div class="card">
                <div style="font-weight:700; margin-bottom:6px;">📄 Документы этого дня</div>
                <div class="chip-row">
                  ${dayDocs
                    .map(
                      (doc) =>
                        `<button class="action-chip primary" data-open-doc="${esc(doc.id)}">${
                          storedDocIds.has(doc.id) ? '📄' : 'ℹ️'
                        } ${esc(doc.title)}</button>`
                    )
                    .join('')}
                </div>
              </div>`
            : ''
        }
      `;
    }

    bindCommonActions(content);
  }

  function renderEventCard(ev) {
    const labels = {
      flight: '✈️ Перелёт',
      hotel: '🏨 Отель',
      transfer: '🚕 Трансфер',
      activity: '🧭 Программа',
      alert: '⚠️ Важно',
      task: '📌 Задача',
      note: '🕒 Тайминг'
    };
    const label = labels[ev.type] || 'Событие';

    let body = '';
    if (ev.airline) body += `<div class="event-meta"><strong>${esc(ev.airline)}</strong></div>`;
    if (ev.route) body += `<div class="event-meta">Маршрут: <strong>${esc(ev.route)}</strong></div>`;
    if (ev.duration) body += `<div class="event-meta">В пути: ${esc(ev.duration)}</div>`;
    if (ev.pnr) body += `<div class="event-meta">Код брони (PNR): <strong>${esc(ev.pnr)}</strong></div>`;
    if (ev.order) body += `<div class="event-meta">Заказ: ${esc(ev.order)}</div>`;
    if (ev.baggage) body += `<div class="event-meta">Багаж: ${esc(ev.baggage)}</div>`;
    if (ev.address) body += `<div class="event-meta">Адрес: ${esc(ev.address)}</div>`;
    if (ev.room) body += `<div class="event-meta">Номер: ${esc(ev.room)}</div>`;
    if (ev.dates) body += `<div class="event-meta">Даты: ${esc(ev.dates)}</div>`;
    if (ev.bookingId) body += `<div class="event-meta">Бронь: <strong>${esc(ev.bookingId)}</strong></div>`;
    if (ev.paymentStatus) body += `<div class="event-meta">Оплата: <strong>${esc(ev.paymentStatus)}</strong></div>`;
    if (ev.details) body += `<div class="event-meta">${linkify(ev.details)}</div>`;
    if (ev.notes) body += `<div class="event-meta">💡 ${linkify(ev.notes)}</div>`;

    const chips = [];
    if (ev.pnr && !ev.pnr.includes('Скачать')) {
      chips.push(`<button class="action-chip primary" data-copy="${esc(ev.pnr)}">📋 PNR ${esc(ev.pnr)}</button>`);
    }
    if (ev.bookingId) {
      const numMatch = ev.bookingId.match(/\d{5,}/);
      if (numMatch) {
        chips.push(`<button class="action-chip" data-copy="${numMatch[0]}">📋 Номер ${numMatch[0]}</button>`);
      }
    }
    if (ev.phone) {
      const cleanTel = ev.phone.replace(/[^+\d]/g, '');
      chips.push(`<a class="action-chip success" href="tel:${cleanTel}">📞 ${esc(ev.phone)}</a>`);
    }
    if (ev.address) {
      const q = encodeURIComponent(ev.address);
      chips.push(`<a class="action-chip" href="https://maps.google.com/?q=${q}" target="_blank" rel="noopener">📍 Карта</a>`);
    }
    if (ev.docIds && ev.docIds.length) {
      ev.docIds.forEach((id) => {
        const doc = getAllDocs().find((d) => d.id === id);
        if (doc) {
          chips.push(`<button class="action-chip primary" data-open-doc="${esc(id)}">📄 ${esc(doc.id)}</button>`);
        }
      });
    }

    return `
      <div class="card event-card type-${esc(ev.type || 'note')}">
        <div class="event-top">
          <span class="event-badge">${label}</span>
          <span class="event-time">${esc(ev.time || '')}</span>
        </div>
        <div class="event-title">${esc(ev.title)}</div>
        ${body}
        ${chips.length ? `<div class="chip-row">${chips.join('')}</div>` : ''}
      </div>
    `;
  }

  // ===== ОТРИСОВКА: ВКЛАДКА «ДЕНЬГИ И КАРТЫ» =====
  function renderMoney() {
    $('toggleUaeTaxi').checked = !!userState.includeUaeTaxi;

    const forecasts = tripData.cards.map(computeCardForecast);
    const alerts = [];

    forecasts.forEach((f) => {
      if (f.totalDeficit > 0) {
        const first = f.firstShortfall;
        const knownNote = f.card.balanceKnown ? '' : ' (баланс ещё не внесён)';
        alerts.push(`
          <div class="card card-alert" style="margin-bottom:10px;">
            <div style="font-weight:800; color:var(--danger);">⚠️ ${esc(f.card.name)}: не хватает ${fmtMoney(f.totalDeficit, f.card.currency)}${knownNote}</div>
            <div style="font-size:13px; margin-top:4px;">
              Первая нехватка: <strong>${esc(first.payment.dueLabel)}</strong> — ${esc(first.payment.title)} (${fmtMoney(first.payment.amount, f.card.currency)}).
              Нужно пополнить минимум на <strong>${fmtMoney(f.totalDeficit, f.card.currency)}</strong>.
            </div>
            <div class="chip-row">
              <button class="action-chip danger" data-card-op="topup" data-card-id="${esc(f.card.id)}">+ Отметить пополнение</button>
              <button class="action-chip" data-card-op="setbal" data-card-id="${esc(f.card.id)}">Задать баланс</button>
            </div>
          </div>
        `);
      }
    });

    $('moneyAlerts').innerHTML = alerts.join('');

    // Ожидаемые возвраты денег
    const refunds = userState.refunds || [];
    $('refundsContainer').innerHTML = refunds.length
      ? `<div class="section-title" style="margin-top:4px;">Ожидаемые возвраты на карты</div>` +
        refunds
          .map((r) => {
            const c = tripData.cards.find((x) => x.id === r.cardId);
            return `
              <div class="card card-warn">
                <div class="pay-row">
                  <div>
                    <div style="font-weight:700;">↩️ Ждём возврат: ${esc(r.title)}</div>
                    <div style="font-size:12.5px; color:var(--text-muted);">Карта: ${esc(c ? c.name : 'другая')} · от ${esc(r.createdAt)}</div>
                  </div>
                  <div style="text-align:right;">
                    <div class="pay-amount" style="color:var(--success);">+${fmtMoney(r.amount, r.currency)}</div>
                    <button class="btn btn-sm btn-success" style="margin-top:6px;" data-refund-ok="${esc(r.id)}">Пришёл ✓</button>
                  </div>
                </div>
              </div>`;
          })
          .join('')
      : '';

    // Бейдж на нижней навигации
    const deficitCount = forecasts.filter((f) => f.totalDeficit > 0).length;
    const moneyBadge = $('moneyNavBadge');
    if (deficitCount > 0) {
      moneyBadge.textContent = String(deficitCount);
      moneyBadge.classList.remove('hidden');
    } else {
      moneyBadge.classList.add('hidden');
    }

    // Карточки карт
    $('cardsContainer').innerHTML = forecasts
      .map((f) => {
        const { card, ladder, totalUpcoming, endBalance, totalDeficit, firstShortfall, ops } = f;
        let statusHtml = '';
        if (!card.balanceKnown && card.balance === 0) {
          statusHtml = `<div class="wallet-status unknown">❔ Введите текущий баланс карты, чтобы видеть точный остаток. К оплате: ${fmtMoney(totalUpcoming, card.currency)}.</div>`;
        } else if (totalDeficit > 0) {
          statusHtml = `<div class="wallet-status deficit">⚠️ Не хватает ${fmtMoney(totalDeficit, card.currency)} (первая просадка: ${esc(firstShortfall.payment.dueLabel)} — ${esc(firstShortfall.payment.title)}). Итог после всех оплат: ${fmtMoney(endBalance, card.currency)}.</div>`;
        } else {
          statusHtml = `<div class="wallet-status ok">✅ На все запланированные оплаты (${fmtMoney(totalUpcoming, card.currency)}) хватает! Остаток после них: ${fmtMoney(endBalance, card.currency)}.</div>`;
        }

        const ladderHtml = ladder.length
          ? `<div class="ladder">
              <div style="font-size:12px; font-weight:700; color:var(--text-soft); margin-bottom:4px;">Очередь списаний с этой карты:</div>
              ${ladder
                .map(
                  ({ payment, after }) => `
                <div class="ladder-row">
                  <div style="min-width:0;">
                    <div style="font-weight:600;">${esc(payment.title)}</div>
                    <div style="font-size:12px; color:var(--text-soft);">${esc(payment.dueLabel)} · ${esc(payment.origAmount || '')}</div>
                  </div>
                  <div style="text-align:right; flex-shrink:0;">
                    <div style="font-weight:700;">−${fmtMoney(payment.amount, card.currency)}</div>
                    <div class="ladder-after ${after < 0 ? 'neg' : 'pos'}">ост. ${fmtMoney(after, card.currency)}</div>
                    <div style="display:flex; gap:4px; justify-content:flex-end; margin-top:4px;">
                      <button class="btn btn-sm" data-edit-pay="${esc(payment.id)}" title="Сменить карту / отменить">✏️</button>
                      <button class="btn btn-sm" data-confirm-pay="${esc(payment.id)}">Оплачено ✓</button>
                    </div>
                  </div>
                </div>`
                )
                .join('')}
            </div>`
          : `<div style="margin-top:10px; font-size:13px; color:var(--success); font-weight:600;">Все запланированные списания по этой карте закрыты.</div>`;

        const opsHtml = ops.length
          ? `<div class="ladder">
              <div style="font-size:12px; font-weight:700; color:var(--text-soft); margin-bottom:4px;">Ваши операции в пути:</div>
              ${ops
                .slice()
                .reverse()
                .map(
                  (o) => `
                <div class="ladder-row">
                  <div>
                    <div style="font-weight:600;">${o.type === 'topup' ? '➕' : '➖'} ${esc(o.title)}</div>
                    <div style="font-size:11.5px; color:var(--text-soft);">${esc(o.date)}</div>
                  </div>
                  <div style="display:flex; align-items:center; gap:8px;">
                    <strong style="color:${o.type === 'topup' ? 'var(--success)' : 'var(--danger)'};">
                      ${o.type === 'topup' ? '+' : '−'}${fmtMoney(o.amount, card.currency)}
                    </strong>
                    <button class="btn btn-sm" data-del-op="${esc(o.id)}" title="Удалить">✕</button>
                  </div>
                </div>`
                )
                .join('')}
            </div>`
          : '';

        return `
          <div class="wallet-card" style="border-top: 4px solid ${esc(card.color)};">
            <div class="wallet-head">
              <div>
                <div class="wallet-name">${esc(card.name)}</div>
                <div class="wallet-mask">${esc(card.mask)} · ${esc(card.balanceDate)}</div>
              </div>
              <div class="wallet-balance">
                <div class="wallet-amount">${card.balanceKnown || card.balance > 0 ? fmtMoney(card.balance, card.currency) : '—'}</div>
              </div>
            </div>
            ${statusHtml}
            ${card.warning ? `<div class="wallet-warning">ℹ️ ${esc(card.warning)}</div>` : ''}
            <div class="wallet-actions">
              <button class="btn btn-success" data-card-op="topup" data-card-id="${esc(card.id)}">+ Пополнить</button>
              <button class="btn btn-danger" data-card-op="expense" data-card-id="${esc(card.id)}">− Расход</button>
              <button class="btn" data-card-op="setbal" data-card-id="${esc(card.id)}">Баланс</button>
            </div>
            ${ladderHtml}
            ${opsHtml}
          </div>
        `;
      })
      .join('');

    // Фильтры списка платежей
    const pFilters = [
      { id: 'pending', label: 'Предстоящие' },
      { id: 'paid', label: 'Оплачено' },
      { id: 'all', label: 'Все активные' },
      { id: 'archived', label: 'Архив (отмены)' }
    ];
    $('payFilters').innerHTML = pFilters
      .map(
        (f) => `<button class="filter-pill ${payFilter === f.id ? 'active' : ''}" data-pfilter="${f.id}">${f.label}</button>`
      )
      .join('');
    $('payFilters').querySelectorAll('.filter-pill').forEach((b) => {
      b.addEventListener('click', () => {
        payFilter = b.dataset.pfilter;
        renderMoney();
      });
    });

    const allPay = getEffectivePayments();
    const filtered = allPay.filter((p) => {
      if (payFilter === 'pending') return p.status === 'pending';
      if (payFilter === 'paid') return p.status === 'paid';
      if (payFilter === 'archived') return p.status === 'archived';
      return p.status !== 'archived';
    });

    $('paymentsContainer').innerHTML = filtered
      .map((p) => {
        const cardObj = tripData.cards.find((c) => c.id === p.cardId);
        const cardName = cardObj ? cardObj.name : 'Прочие карты / оплачено ранее';
        const statusLabel =
          p.status === 'paid' ? 'Оплачено' : p.status === 'archived' ? 'Отменено' : 'Ожидает оплаты';
        const statusCls =
          p.status === 'paid' ? 'status-paid' : p.status === 'archived' ? 'status-archived' : 'status-pending';

        return `
          <div class="card">
            <div class="pay-row">
              <div>
                <span class="status-tag ${statusCls}">${statusLabel}</span>
                <span style="font-size:12px; color:var(--text-soft); margin-left:6px;">${esc(p.category)}</span>
                <div style="font-weight:700; margin-top:4px;">${esc(p.title)}</div>
                <div style="font-size:12.5px; color:var(--text-muted); margin-top:2px;">
                  📅 ${esc(p.paidDate || p.dueLabel)} · 💳 ${esc(cardName)}
                </div>
                ${p.origAmount ? `<div style="font-size:12px; color:var(--text-soft);">Сумма по документу: ${esc(p.origAmount)}</div>` : ''}
                ${p.cancelDeadline ? `<div style="font-size:12px; color:var(--warn);">Бесплатная отмена до: ${esc(p.cancelDeadline)}</div>` : ''}
                ${p.note ? `<div style="font-size:12px; color:var(--text-soft); margin-top:3px;">${esc(p.note)}</div>` : ''}
              </div>
              <div style="text-align:right;">
                <div class="pay-amount">${fmtMoney(p.actualAmount != null ? p.actualAmount : p.amount, p.currency)}</div>
                ${
                  p.status === 'pending'
                    ? `<div style="display:flex; gap:4px; justify-content:flex-end; margin-top:8px;">
                        <button class="btn btn-sm" data-edit-pay="${esc(p.id)}" title="Сменить карту / отменить">✏️</button>
                        <button class="btn btn-sm btn-primary" data-confirm-pay="${esc(p.id)}">Оплачено ✓</button>
                      </div>`
                    : p.status === 'paid'
                    ? `<div style="display:flex; gap:4px; justify-content:flex-end; margin-top:8px;">
                        ${userState.paidOverrides[p.id] ? `<button class="btn btn-sm" data-undo-pay="${esc(p.id)}">↺</button>` : ''}
                        <button class="btn btn-sm" data-req-refund="${esc(p.id)}">Возврат</button>
                      </div>`
                    : `<button class="btn btn-sm" style="margin-top:8px;" data-restore-pay="${esc(p.id)}">Восстановить</button>`
                }
              </div>
            </div>
          </div>
        `;
      })
      .join('');

    // Сводка по валютам (без смешивания!)
    const byCur = {};
    allPay
      .filter((p) => p.status !== 'archived' && !p.isSubscription)
      .forEach((p) => {
        const cur = p.currency || 'OTHER';
        if (!byCur[cur]) byCur[cur] = { paid: 0, pending: 0 };
        const val = Number(p.actualAmount != null ? p.actualAmount : p.amount || 0);
        if (p.status === 'paid') byCur[cur].paid += val;
        else byCur[cur].pending += val;
      });

    $('currencySummary').innerHTML = Object.entries(byCur)
      .map(
        ([cur, s]) => `
        <div class="ladder-row">
          <strong>${esc(cur)}</strong>
          <div style="text-align:right;">
            <span style="color:var(--success); font-weight:700;">Оплачено: ${fmtMoney(s.paid, cur)}</span><br/>
            <span style="color:var(--warn); font-weight:700;">Осталось: ${fmtMoney(s.pending, cur)}</span>
          </div>
        </div>`
      )
      .join('');

    // Привязка обработчиков на вкладке «Деньги»
    const tabMoney = $('tab-money');
    tabMoney.querySelectorAll('[data-card-op]').forEach((btn) => {
      btn.addEventListener('click', () => openCardOpModal(btn.dataset.cardId, btn.dataset.cardOp));
    });
    tabMoney.querySelectorAll('[data-confirm-pay]').forEach((btn) => {
      btn.addEventListener('click', () => openConfirmPaymentModal(btn.dataset.confirmPay));
    });
    tabMoney.querySelectorAll('[data-undo-pay]').forEach((btn) => {
      btn.addEventListener('click', () => undoConfirmedPayment(btn.dataset.undoPay));
    });
    tabMoney.querySelectorAll('[data-del-op]').forEach((btn) => {
      btn.addEventListener('click', () => deleteExtraOp(btn.dataset.delOp));
    });
    tabMoney.querySelectorAll('[data-edit-pay]').forEach((btn) => {
      btn.addEventListener('click', () => openEditPaymentModal(btn.dataset.editPay));
    });
    tabMoney.querySelectorAll('[data-req-refund]').forEach((btn) => {
      btn.addEventListener('click', () => openRequestRefundModal(btn.dataset.reqRefund));
    });
    tabMoney.querySelectorAll('[data-refund-ok]').forEach((btn) => {
      btn.addEventListener('click', () => confirmRefundReceived(btn.dataset.refundOk));
    });
    tabMoney.querySelectorAll('[data-restore-pay]').forEach((btn) => {
      btn.addEventListener('click', () => {
        userState.paidOverrides[btn.dataset.restorePay] = {
          ...(userState.paidOverrides[btn.dataset.restorePay] || {}),
          status: 'pending'
        };
        saveUserState();
        renderMoney();
        showToast('Платёж возвращён в предстоящие');
      });
    });
  }

  function openEditPaymentModal(paymentId) {
    const pay = getEffectivePayments().find((p) => p.id === paymentId);
    if (!pay) return;
    const cardOptions = tripData.cards
      .map((c) => `<option value="${esc(c.id)}" ${c.id === pay.cardId ? 'selected' : ''}>${esc(c.name)} (${esc(c.currency)})</option>`)
      .join('');

    openModal(`
      <h3>Изменить платёж / сменить карту</h3>
      <div class="field">
        <label>Название (например, новый отель)</label>
        <input id="epTitle" type="text" value="${esc(pay.title)}" />
      </div>
      <div class="field">
        <label>Карта списания (если карта заблокирована — выберите другую)</label>
        <select id="epCard">${cardOptions}</select>
      </div>
      <div class="field">
        <label>Сумма (в валюте выбранной карты)</label>
        <input id="epAmount" type="number" step="0.01" inputmode="decimal" value="${pay.amount}" />
      </div>
      <div class="field">
        <label>Дата списания</label>
        <input id="epDate" type="date" value="${esc(pay.dueDate || '2026-12-26')}" />
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Закрыть</button>
        <button class="btn btn-primary" id="mSave">Сохранить</button>
      </div>
      <button class="btn btn-danger" style="width:100%; margin-top:10px;" id="mCancelPay">✕ Отменить платёж (бронь отменена)</button>
    `);

    $('mCancel').addEventListener('click', closeModal);
    $('mSave').addEventListener('click', () => {
      const newCardId = $('epCard').value;
      const newCard = tripData.cards.find((c) => c.id === newCardId);
      const amt = parseFloat(($('epAmount').value || '').replace(',', '.'));
      if (Number.isNaN(amt) || amt < 0) {
        showToast('Введите корректную сумму');
        return;
      }
      const dVal = $('epDate').value || pay.dueDate;
      const dLabel = dVal ? dVal.split('-').reverse().slice(0, 2).join('.') : pay.dueLabel;
      userState.paidOverrides[paymentId] = {
        ...(userState.paidOverrides[paymentId] || {}),
        title: ($('epTitle').value || '').trim() || pay.title,
        cardId: newCardId,
        currency: newCard ? newCard.currency : pay.currency,
        amount: amt,
        dueDate: dVal,
        dueLabel: dLabel,
        status: 'pending'
      };
      saveUserState();
      closeModal();
      renderMoney();
      showToast('Платёж обновлён, прогноз пересчитан ✅');
    });

    $('mCancelPay').addEventListener('click', () => {
      userState.paidOverrides[paymentId] = {
        ...(userState.paidOverrides[paymentId] || {}),
        status: 'archived'
      };
      saveUserState();
      closeModal();
      renderMoney();
      showToast('Платёж отменён — деньги освобождены в прогнозе ✅');
    });
  }

  function openNewPaymentModal() {
    const cardOptions = tripData.cards
      .map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.currency)})</option>`)
      .join('');

    openModal(`
      <h3>+ Новый платёж (новый отель / бронь)</h3>
      <div class="field">
        <label>За что</label>
        <input id="npTitle" type="text" placeholder="Например: Новый отель в Джайпуре" />
      </div>
      <div class="field">
        <label>Категория</label>
        <select id="npCat">
          <option value="Жильё">Жильё</option>
          <option value="Перелёт">Перелёт</option>
          <option value="Транспорт">Транспорт</option>
          <option value="Активности">Активности</option>
          <option value="Прочее">Прочее</option>
        </select>
      </div>
      <div class="field">
        <label>Карта / способ оплаты</label>
        <select id="npCard">${cardOptions}</select>
      </div>
      <div class="field">
        <label>Сумма (в валюте карты)</label>
        <input id="npAmount" type="number" step="0.01" inputmode="decimal" placeholder="Например: 120" />
      </div>
      <div class="field">
        <label>Дата списания</label>
        <input id="npDate" type="date" value="${new Date().toISOString().slice(0, 10)}" />
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-primary" id="mAdd">Добавить</button>
      </div>
    `);

    $('mCancel').addEventListener('click', closeModal);
    $('mAdd').addEventListener('click', () => {
      const title = ($('npTitle').value || '').trim();
      const amt = parseFloat(($('npAmount').value || '').replace(',', '.'));
      if (!title || Number.isNaN(amt) || amt <= 0) {
        showToast('Укажите название и сумму');
        return;
      }
      const cardId = $('npCard').value;
      const card = tripData.cards.find((c) => c.id === cardId);
      const dVal = $('npDate').value || new Date().toISOString().slice(0, 10);
      const dLabel = dVal.split('-').reverse().slice(0, 2).join('.');
      if (!userState.customPayments) userState.customPayments = [];
      userState.customPayments.push({
        id: 'cpay_' + Date.now(),
        title,
        category: $('npCat').value,
        cardId,
        amount: amt,
        currency: card ? card.currency : 'USD',
        dueDate: dVal,
        dueLabel: dLabel,
        status: 'pending',
        note: 'Добавлено вручную в пути'
      });
      saveUserState();
      closeModal();
      renderMoney();
      if (card) {
        const f = computeCardForecast(card);
        if (f.totalDeficit > 0) {
          showToast(`Добавлено! Внимание: по ${card.name} не хватает ${fmtMoney(f.totalDeficit, card.currency)}`, 4000);
          return;
        }
      }
      showToast('Новый платёж добавлен в календарь ✅');
    });
  }

  function openRequestRefundModal(paymentId) {
    const pay = getEffectivePayments().find((p) => p.id === paymentId);
    if (!pay) return;
    const cardOptions = tripData.cards
      .map((c) => `<option value="${esc(c.id)}" ${c.id === pay.cardId ? 'selected' : ''}>${esc(c.name)} (${esc(c.currency)})</option>`)
      .join('');
    openModal(`
      <h3>Оформить ожидание возврата</h3>
      <div style="font-size:13px; color:var(--text-muted); margin-bottom:12px;">
        Если бронь отменена, но деньги ещё не вернулись на карту — поставьте возврат на контроль. Когда деньги придут, нажмёте «Пришёл ✓» и баланс увеличится.
      </div>
      <div class="field">
        <label>На какую карту ждём возврат</label>
        <select id="rfCard">${cardOptions}</select>
      </div>
      <div class="field">
        <label>Ожидаемая сумма возврата (в валюте карты)</label>
        <input id="rfAmount" type="number" step="0.01" inputmode="decimal" value="${pay.actualAmount != null ? pay.actualAmount : pay.amount}" />
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-primary" id="mSave">Поставить на контроль</button>
      </div>
    `);
    $('mCancel').addEventListener('click', closeModal);
    $('mSave').addEventListener('click', () => {
      const amt = parseFloat(($('rfAmount').value || '').replace(',', '.'));
      if (Number.isNaN(amt) || amt <= 0) {
        showToast('Введите сумму возврата');
        return;
      }
      const cardId = $('rfCard').value;
      const card = tripData.cards.find((c) => c.id === cardId);
      if (!userState.refunds) userState.refunds = [];
      userState.refunds.push({
        id: 'rf_' + Date.now(),
        title: pay.title,
        cardId,
        amount: amt,
        currency: card ? card.currency : pay.currency,
        createdAt: new Date().toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' })
      });
      userState.paidOverrides[paymentId] = {
        ...(userState.paidOverrides[paymentId] || {}),
        status: 'archived'
      };
      saveUserState();
      closeModal();
      renderMoney();
      showToast('Возврат поставлен на контроль ↩️');
    });
  }

  function confirmRefundReceived(refundId) {
    const idx = (userState.refunds || []).findIndex((r) => r.id === refundId);
    if (idx === -1) return;
    const r = userState.refunds[idx];
    const card = tripData.cards.find((c) => c.id === r.cardId);
    const nowLabel = new Date().toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' });
    if (card) {
      const cs = getCardState(card);
      userState.cardBalances[card.id] = {
        balance: Math.round((cs.balance + Number(r.amount)) * 100) / 100,
        balanceKnown: true,
        updatedAt: nowLabel
      };
      userState.extraOps.push({
        id: 'op_' + Date.now(),
        cardId: card.id,
        type: 'topup',
        amount: Number(r.amount),
        title: `Возврат: ${r.title}`,
        date: nowLabel
      });
    }
    userState.refunds.splice(idx, 1);
    saveUserState();
    renderMoney();
    showToast(`Возврат ${fmtMoney(r.amount, r.currency)} зачислен на баланс ✅`, 3200);
  }

  function openAddDayNoteModal(dateStr) {
    openModal(`
      <h3>+ Изменение дня (${esc(dateStr)})</h3>
      <div class="field">
        <label>Что изменилось (новый отель / перенос рейса / сафари)</label>
        <input id="dnTitle" type="text" placeholder="Например: Новый отель / Сафари перенесено" />
      </div>
      <div class="field">
        <label>Время (необязательно)</label>
        <input id="dnTime" type="text" placeholder="Например: 04:15 или заезд 14:00" />
      </div>
      <div class="field">
        <label>Подробности (адрес, номер брони, контакт)</label>
        <textarea id="dnDetails" rows="3" placeholder="Адрес, телефон, номер брони…"></textarea>
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-primary" id="mSave">Добавить</button>
      </div>
    `);
    $('mCancel').addEventListener('click', closeModal);
    $('mSave').addEventListener('click', () => {
      const title = ($('dnTitle').value || '').trim();
      if (!title) {
        showToast('Введите заголовок изменения');
        return;
      }
      if (!userState.dayNotes) userState.dayNotes = {};
      if (!userState.dayNotes[dateStr]) userState.dayNotes[dateStr] = [];
      userState.dayNotes[dateStr].unshift({
        id: 'dn_' + Date.now(),
        title,
        time: ($('dnTime').value || '').trim(),
        details: ($('dnDetails').value || '').trim()
      });
      saveUserState();
      closeModal();
      renderPlan();
      showToast('Изменение добавлено в план ✅');
    });
  }

  function openCardOpModal(cardId, opType) {
    const card = getCardState(tripData.cards.find((c) => c.id === cardId));
    const titles = {
      topup: `Пополнение: ${card.name}`,
      expense: `Непредвиденный расход: ${card.name}`,
      setbal: `Задать баланс: ${card.name}`
    };

    const defaultAmt =
      opType === 'setbal' ? card.balance : opType === 'topup' && card.recommendedTopUp ? card.recommendedTopUp : '';

    openModal(`
      <h3>${esc(titles[opType])}</h3>
      <div style="font-size:13px; color:var(--text-soft); margin-bottom:12px;">
        Текущий остаток: <strong>${fmtMoney(card.balance, card.currency)}</strong>
      </div>
      <div class="field">
        <label>Сумма (${esc(card.currency)})</label>
        <input id="opAmount" type="number" step="0.01" inputmode="decimal" value="${defaultAmt}" placeholder="Например: 100" />
      </div>
      ${
        opType !== 'setbal'
          ? `<div class="field">
              <label>Комментарий</label>
              <input id="opTitle" type="text" placeholder="${
                opType === 'topup' ? 'Пополнение карты' : 'Например: такси, ужин, аптека'
              }" />
            </div>`
          : ''
      }
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-primary" id="mSave">Сохранить</button>
      </div>
    `);

    $('mCancel').addEventListener('click', closeModal);
    $('mSave').addEventListener('click', () => {
      const val = parseFloat(($('opAmount').value || '').replace(',', '.'));
      if (Number.isNaN(val) || (opType !== 'setbal' && val <= 0)) {
        showToast('Введите корректную сумму');
        return;
      }
      const nowLabel = new Date().toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' });
      let newBal = card.balance;
      if (opType === 'setbal') {
        newBal = Math.round(val * 100) / 100;
      } else if (opType === 'topup') {
        newBal = Math.round((card.balance + val) * 100) / 100;
        userState.extraOps.push({
          id: 'op_' + Date.now(),
          cardId,
          type: 'topup',
          amount: val,
          title: ($('opTitle').value || '').trim() || 'Пополнение карты',
          date: nowLabel
        });
      } else if (opType === 'expense') {
        newBal = Math.round((card.balance - val) * 100) / 100;
        userState.extraOps.push({
          id: 'op_' + Date.now(),
          cardId,
          type: 'expense',
          amount: val,
          title: ($('opTitle').value || '').trim() || 'Непредвиденный расход',
          date: nowLabel
        });
      }

      userState.cardBalances[cardId] = {
        balance: newBal,
        balanceKnown: true,
        updatedAt: nowLabel
      };
      saveUserState();
      closeModal();
      renderMoney();

      // Проверка: если после расхода возник дефицит — сразу предупреждаем!
      const updatedForecast = computeCardForecast(tripData.cards.find((c) => c.id === cardId));
      if (opType === 'expense' && updatedForecast.totalDeficit > 0) {
        const fs = updatedForecast.firstShortfall;
        openModal(`
          <h3 style="color:var(--danger);">⚠️ Не хватает денег на следующие оплаты!</h3>
          <p style="font-size:14px; line-height:1.5;">
            После расхода баланс карты <strong>${esc(card.name)}</strong> стал <strong>${fmtMoney(newBal, card.currency)}</strong>.<br/><br/>
            Для оплаты <strong>${esc(fs.payment.title)}</strong> (${esc(fs.payment.dueLabel)}) не хватит денег.<br/>
            Нужно пополнить карту минимум на <strong style="color:var(--danger);">${fmtMoney(updatedForecast.totalDeficit, card.currency)}</strong>.
          </p>
          <button class="btn btn-primary" style="width:100%;" id="mOkAlert">Понятно</button>
        `);
        $('mOkAlert').addEventListener('click', closeModal);
      } else {
        showToast(`Баланс обновлён: ${fmtMoney(newBal, card.currency)}`);
      }
    });
  }

  function openConfirmPaymentModal(paymentId) {
    const pay = getEffectivePayments().find((p) => p.id === paymentId);
    if (!pay) return;
    const card = tripData.cards.find((c) => c.id === pay.cardId);
    const cs = card ? getCardState(card) : null;

    openModal(`
      <h3>Подтвердить оплату</h3>
      <div style="font-weight:700; margin-bottom:4px;">${esc(pay.title)}</div>
      <div style="font-size:13px; color:var(--text-soft); margin-bottom:12px;">
        Карта: ${esc(card ? card.name : 'другая')} · По плану: ${fmtMoney(pay.amount, pay.currency)}
      </div>
      <div class="field">
        <label>Фактически списанная сумма (${esc(pay.currency)})</label>
        <input id="cpAmount" type="number" step="0.01" inputmode="decimal" value="${pay.amount}" />
      </div>
      <div class="field">
        <label>Дата списания</label>
        <input id="cpDate" type="date" value="${new Date().toISOString().slice(0, 10)}" />
      </div>
      <div class="field">
        <label>Комментарий (необязательно)</label>
        <input id="cpNote" type="text" placeholder="Например: списано по курсу банка" />
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-success" id="mConfirm">Подтвердить ✓</button>
      </div>
    `);

    $('mCancel').addEventListener('click', closeModal);
    $('mConfirm').addEventListener('click', () => {
      const actual = parseFloat(($('cpAmount').value || '').replace(',', '.'));
      if (Number.isNaN(actual) || actual < 0) {
        showToast('Введите корректную сумму');
        return;
      }
      const dateVal = $('cpDate').value || new Date().toISOString().slice(0, 10);
      const niceDate = dateVal.split('-').reverse().slice(0, 2).join('.');
      userState.paidOverrides[paymentId] = {
        status: 'paid',
        actualAmount: actual,
        paidDate: `Оплачено ${niceDate}`,
        note: ($('cpNote').value || '').trim()
      };

      if (cs) {
        const newBal = Math.round((cs.balance - actual) * 100) / 100;
        userState.cardBalances[card.id] = {
          balance: newBal,
          balanceKnown: true,
          updatedAt: niceDate
        };
      }

      saveUserState();
      closeModal();
      renderMoney();

      if (card) {
        const f = computeCardForecast(card);
        if (f.totalDeficit === 0) {
          showToast(`Оплачено! Остаток ${fmtMoney(f.card.balance, card.currency)} — на остальные хватает ✅`, 3500);
        } else {
          showToast(`Оплачено! Внимание: на следующие не хватает ${fmtMoney(f.totalDeficit, card.currency)}`, 4000);
        }
      } else {
        showToast('Оплата подтверждена ✅');
      }
    });
  }

  function undoConfirmedPayment(paymentId) {
    const ov = userState.paidOverrides[paymentId];
    if (!ov) return;
    const pay = tripData.payments.find((p) => p.id === paymentId);
    if (pay && pay.cardId) {
      const card = tripData.cards.find((c) => c.id === pay.cardId);
      if (card) {
        const cs = getCardState(card);
        userState.cardBalances[card.id] = {
          balance: Math.round((cs.balance + Number(ov.actualAmount || pay.amount)) * 100) / 100,
          balanceKnown: true,
          updatedAt: new Date().toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' })
        };
      }
    }
    delete userState.paidOverrides[paymentId];
    saveUserState();
    renderMoney();
    showToast('Статус оплаты возвращён');
  }

  function deleteExtraOp(opId) {
    const idx = userState.extraOps.findIndex((o) => o.id === opId);
    if (idx === -1) return;
    const op = userState.extraOps[idx];
    const card = tripData.cards.find((c) => c.id === op.cardId);
    if (card) {
      const cs = getCardState(card);
      const delta = op.type === 'topup' ? -op.amount : op.amount;
      userState.cardBalances[card.id] = {
        balance: Math.round((cs.balance + delta) * 100) / 100,
        balanceKnown: true,
        updatedAt: new Date().toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' })
      };
    }
    userState.extraOps.splice(idx, 1);
    saveUserState();
    renderMoney();
    showToast('Операция удалена, баланс скорректирован');
  }

  // ===== ОТРИСОВКА: ВКЛАДКА «ДОКУМЕНТЫ» =====
  function getAllDocs() {
    return [...tripData.documents, ...(userState.customDocs || [])];
  }

  function renderDocs() {
    const allDocs = getAllDocs();
    const savedCount = allDocs.filter((d) => storedDocIds.has(d.id)).length;
    $('docsStats').textContent =
      savedCount > 0
        ? `Сохранено в памяти телефона: ${savedCount} из ${allDocs.length} файлов. Работают без интернета.`
        : `Каталог из ${allDocs.length} документов загружен. PDF-файлы можно упаковать со мной на Маке или добавить прямо с телефона.`;

    const owners = [
      { id: 'all', label: 'Все' },
      { id: 'denis', label: '👤 Денис' },
      { id: 'nataliia', label: '👩 Наталия' },
      { id: 'shared', label: '👥 Общие' }
    ];
    $('docOwnerFilters').innerHTML = owners
      .map(
        (o) => `<button class="filter-pill ${docOwnerFilter === o.id ? 'active' : ''}" data-owner="${o.id}">${o.label}</button>`
      )
      .join('');
    $('docOwnerFilters').querySelectorAll('.filter-pill').forEach((b) => {
      b.addEventListener('click', () => {
        docOwnerFilter = b.dataset.owner;
        renderDocs();
      });
    });

    const types = ['all', 'Виза', 'Билет', 'Отель', 'Трансфер', 'Страховка', 'Медицина'];
    $('docTypeFilters').innerHTML = types
      .map(
        (t) =>
          `<button class="filter-pill ${docTypeFilter === t ? 'active' : ''}" data-dtype="${t}">${
            t === 'all' ? 'Все типы' : t
          }</button>`
      )
      .join('');
    $('docTypeFilters').querySelectorAll('.filter-pill').forEach((b) => {
      b.addEventListener('click', () => {
        docTypeFilter = b.dataset.dtype;
        renderDocs();
      });
    });

    const filtered = allDocs.filter((d) => {
      if (docOwnerFilter !== 'all' && d.owner !== docOwnerFilter) return false;
      if (docTypeFilter !== 'all' && d.type !== docTypeFilter) return false;
      return true;
    });

    $('docsContainer').innerHTML = filtered
      .map((d) => {
        const hasBlob = storedDocIds.has(d.id);
        const ownerTag = d.owner === 'denis' ? 'Денис' : d.owner === 'nataliia' ? 'Наталия' : 'Общий';
        const statusCls = d.status === 'missing' ? 'card-warn' : d.status === 'warning' ? 'card-warn' : '';
        return `
          <div class="card ${statusCls}">
            <div class="doc-item">
              <div style="min-width:0;">
                <div style="font-size:11.5px; color:var(--text-soft); font-weight:700;">
                  ${esc(d.type)} · ${esc(ownerTag)} · ${esc(d.day || '')}${d.privateDoc ? ' · 🔒 Личное' : ''}
                </div>
                <div class="doc-title">${esc(d.title)}</div>
                <div class="doc-meta">${esc(d.meta || '')}</div>
              </div>
              <div style="flex-shrink:0;">
                ${
                  hasBlob
                    ? `<button class="btn btn-sm btn-primary" data-open-doc="${esc(d.id)}">Открыть</button>`
                    : `<button class="btn btn-sm" data-open-doc="${esc(d.id)}">Инфо</button>`
                }
              </div>
            </div>
          </div>
        `;
      })
      .join('');

    bindCommonActions($('docsContainer'));
  }

  let activeDocBlobUrl = null;

  async function openDocument(docId) {
    const doc = getAllDocs().find((d) => d.id === docId);
    let stored = null;
    try {
      stored = await dbGet('docs', docId);
    } catch (_) {}

    if (stored && stored.bytes) {
      if (activeDocBlobUrl) {
        try { URL.revokeObjectURL(activeDocBlobUrl); } catch (_) {}
      }
      const mime = stored.mime || 'application/pdf';
      const blob = new Blob([stored.bytes], { type: mime });
      const url = URL.createObjectURL(blob);
      activeDocBlobUrl = url;
      const safeName = ((doc ? doc.title : docId) || 'document').replace(/[^\wа-яА-ЯёЁ\s.-]/g, '').trim() + (mime.includes('pdf') ? '.pdf' : '.jpg');
      const isImg = mime.startsWith('image/');

      openModal(`
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; margin-bottom:10px;">
          <div>
            <h3 style="margin:0;">${esc(doc ? doc.title : docId)}</h3>
            <div style="font-size:12.5px; color:var(--text-soft); margin-top:2px;">${esc(doc?.meta || 'Офлайн-документ')}</div>
          </div>
          <button class="btn btn-sm" id="mCloseDoc">✕</button>
        </div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:12px;">
          <a class="btn btn-primary" style="text-decoration:none;" href="${url}" target="_blank" rel="noopener">📄 Весь экран</a>
          <button class="btn" id="mShareDoc">📤 Открыть в iOS</button>
        </div>
        ${
          isImg
            ? `<img src="${url}" style="width:100%; border-radius:12px; border:1px solid var(--border);" alt="${esc(doc?.title || '')}" />`
            : `<iframe src="${url}" style="width:100%; height:56vh; border:1px solid var(--border); border-radius:12px; background:#fff;"></iframe>`
        }
        <a class="btn" style="width:100%; text-decoration:none; margin-top:10px;" href="${url}" download="${esc(safeName)}">⬇️ Скачать файл (${(blob.size / 1024).toFixed(0)} КБ)</a>
      `);

      $('mCloseDoc').addEventListener('click', closeModal);
      $('mShareDoc').addEventListener('click', async () => {
        try {
          const file = new File([blob], safeName, { type: mime });
          if (navigator.canShare && navigator.canShare({ files: [file] })) {
            await navigator.share({ files: [file], title: doc ? doc.title : docId });
            return;
          }
        } catch (err) {
          if (err && err.name === 'AbortError') return;
        }
        window.open(url, '_blank');
      });
      return;
    }

    openModal(`
      <h3>${esc(doc ? doc.title : docId)}</h3>
      <p style="font-size:14px; color:var(--text-muted);">${esc(doc?.meta || 'Файл ещё не прикреплён к офлайн-сейфу.')}</p>
      <div style="font-size:12.5px; color:var(--text-soft); margin-bottom:14px;">
        Вы можете прикрепить этот PDF или фото прямо с телефона (или упаковать все файлы с Мака).
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Закрыть</button>
        <button class="btn btn-primary" id="mAttach">Прикрепить файл</button>
      </div>
    `);
    $('mCancel').addEventListener('click', closeModal);
    $('mAttach').addEventListener('click', () => {
      closeModal();
      const input = $('addDocInput');
      input.dataset.targetDocId = docId;
      input.click();
    });
  }

  // ===== МЕДИЦИНСКИЙ МОДУЛЬ И ГИБКИЙ ЧЕК-ЛИСТ ЛЕКАРСТВ / АПТЕЧКИ =====
  function getMedState() {
    if (!userState.medical) userState.medical = createDefaultMedical();
    if (!userState.medical.kit) userState.medical.kit = {};
    return userState.medical;
  }

  function renderMedical() {
    const container = $('medicalContainer');
    if (!container || !tripData.medical) return;
    const med = tripData.medical;
    const ms = getMedState();
    const sel = ms.selectedPlan; // null | 'A' | 'B'
    const isPurchased = !!(sel && ms.purchased);

    const parentStatusHtml = isPurchased
      ? `<span class="status-tag status-paid">✅ Выполнено — куплен План ${sel}</span>`
      : sel
      ? `<span class="status-tag status-pending">Выбран План ${sel} — ожидает покупки</span>`
      : `<span class="status-tag status-pending">Ожидает выбора и покупки</span>`;

    const renderPlanCard = (planKey) => {
      const plan = med.plans[planKey];
      const isSelected = sel === planKey;
      const isOtherSelected = sel && sel !== planKey;
      const isInactive = isOtherSelected;

      let stateCls = '';
      if (isSelected && ms.purchased) stateCls = 'purchased';
      else if (isSelected) stateCls = 'selected';
      else if (isInactive) stateCls = 'inactive';

      let badgeHtml = '';
      if (isSelected && ms.purchased) {
        badgeHtml = `<span class="status-tag status-paid">✅ Куплен (выбран)</span>`;
      } else if (isSelected) {
        badgeHtml = `<span class="status-tag" style="background:var(--primary-soft);color:var(--primary);">Выбран</span>`;
      } else if (isOtherSelected && ms.purchased) {
        badgeHtml = `<span class="status-tag status-archived">Не выбран / неактуален</span>`;
      } else if (isOtherSelected) {
        badgeHtml = `<span class="status-tag status-archived">Не выбран</span>`;
      } else {
        badgeHtml = `<span class="status-tag status-pending">${esc(plan.badge)}</span>`;
      }

      let actionButtons = '';
      if (!sel) {
        actionButtons = `
          <div class="chip-row" style="margin-top:8px;">
            <button class="btn btn-sm btn-primary" data-med-select="${planKey}">Выбрать План ${planKey}</button>
            <button class="btn btn-sm btn-success" data-med-buy="${planKey}">Отметить покупку (${planKey}) ✓</button>
          </div>`;
      } else if (isSelected) {
        actionButtons = `
          <div class="chip-row" style="margin-top:8px;">
            <button class="btn btn-sm" data-med-reset="1">↺ Отменить / сменить выбор</button>
          </div>`;
      } else if (isOtherSelected && !ms.purchased) {
        actionButtons = `
          <div class="chip-row" style="margin-top:8px;">
            <button class="btn btn-sm" data-med-select="${planKey}">Переключить на План ${planKey}</button>
          </div>`;
      } else {
        actionButtons = `
          <div style="font-size:12px; color:var(--text-soft); margin-top:6px;">
            Заблокирован, пока отмечена покупка Плана ${sel}. Чтобы выбрать этот вариант, сначала нажмите «Отменить / сменить выбор» у Плана ${sel}.
          </div>`;
      }

      return `
        <div class="med-plan ${stateCls}">
          <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; flex-wrap:wrap;">
            <div style="font-weight:700; font-size:14.5px;">${esc(plan.name)}</div>
            ${badgeHtml}
          </div>
          <div style="font-size:13px; color:var(--text-muted); margin-top:6px;">${esc(plan.scheme)}</div>
          <div style="font-size:12.5px; color:var(--text-muted); margin-top:4px;"><strong>Важно:</strong> ${esc(plan.rules)}</div>
          <div style="font-size:12.5px; color:var(--warn); margin-top:4px;">⚠️ ${esc(plan.warnings)}</div>
          ${actionButtons}
        </div>
      `;
    };

    const stepsHtml = sel
      ? `
        <div class="med-step-box">
          <div style="font-weight:700; font-size:13.5px; margin-bottom:6px;">
            Контроль выбранного препарата (План ${sel} — только Денис)
          </div>
          <label class="med-check-row">
            <input class="task-check" type="checkbox" id="medAgreed" ${ms.agreedWithDoctor ? 'checked' : ''} />
            <span>Препарат выбран и согласован с врачом</span>
          </label>
          <label class="med-check-row">
            <input class="task-check" type="checkbox" id="medRecipe" ${ms.recipeReceived ? 'checked' : ''} />
            <span>Рецепт получен</span>
          </label>
          <label class="med-check-row">
            <input class="task-check" type="checkbox" id="medPurchased" ${ms.purchased ? 'checked' : ''} />
            <span><strong>Лекарство приобретено</strong> <span style="color:var(--text-soft);">(автоматически закрывает покупку и переводит альтернативу в «не выбран / неактуален»)</span></span>
          </label>
          <div class="med-field-grid">
            <div>
              <label for="medTablets">Количество купленных таблеток (вручную)</label>
              <input id="medTablets" type="text" inputmode="numeric" value="${esc(ms.tabletsCount || '')}" placeholder="Например: 8 шт." />
            </div>
            <div>
              <label for="medStartDate">Фактическая дата начала приёма (покупка ≠ старт!)</label>
              <input id="medStartDate" type="date" value="${esc(ms.startDate || '')}" />
            </div>
            <div>
              <label for="medConfirmedScheme">Подтверждённая врачом схема и дата окончания курса</label>
              <input id="medConfirmedScheme" type="text" value="${esc(ms.confirmedScheme || '')}" placeholder="Заполнить после уточнения у врача" />
            </div>
          </div>
          <label class="med-check-row" style="margin-top:6px;">
            <input class="task-check" type="checkbox" id="medCompleted" ${ms.courseCompleted ? 'checked' : ''} />
            <span>Курс завершён</span>
          </label>
          <div style="font-size:12px; color:var(--text-soft); margin-top:6px;">
            ℹ️ Покупка лекарства не означает начало его приёма. Календарь приёма автоматически не рассчитывается до подтверждения фактического препарата, даты начала и продолжительности врачом.
          </div>
        </div>
      `
      : `
        <div style="font-size:12.5px; color:var(--text-soft); margin-top:10px;">
          Выберите План А или План Б выше, чтобы отметить рецепт, покупку, количество таблеток и фактическое начало курса. Одновременное назначение планов А и Б исключено.
        </div>
      `;

    const kitTotal = med.kitItems.length;
    const kitDone = med.kitItems.filter((k) => !!ms.kit[k.id]).length;

    container.innerHTML = `
      <div class="card card-warn">
        <div style="font-weight:700; font-size:14px;">👤 Только для Дениса · H-Clinic (24.12.2026)</div>
        <div style="font-size:13px; color:var(--text-muted); margin-top:4px;">${esc(med.consultationSummary)}</div>
        <div style="font-size:13px; font-weight:700; color:var(--danger); margin-top:6px;">⚠️ ${esc(med.scopeWarning)}</div>
        <div class="chip-row">
          <button class="action-chip primary" data-open-doc="${esc(med.docId)}">🔒 Заключение и рецепты (PDF)</button>
          <a class="action-chip success" href="tel:+79959005500">📞 Т-Страх +7 995 900 55 00</a>
          <a class="action-chip success" href="tel:+35622480218">📞 NIC +356 2248 0218</a>
        </div>
        <div style="font-size:12px; color:var(--text-soft); margin-top:6px;">
          При неотложном состоянии первична медпомощь; при возможности обращаться в ассистанс до оплаты. По п. 9.4.1 Т-Страхование малярию исключает; по NIC лечение малярии отдельно не подтверждено.
        </div>
      </div>

      <div class="card ${isPurchased ? 'card-ok' : ''}">
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; flex-wrap:wrap;">
          <div style="font-weight:800; font-size:15px;">💊 Приобрести препарат для профилактики малярии</div>
          ${parentStatusHtml}
        </div>
        ${renderPlanCard('A')}
        ${renderPlanCard('B')}
        ${stepsHtml}
      </div>

      <div class="card">
        <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px; flex-wrap:wrap;">
          <div style="font-weight:700; font-size:14.5px;">${esc(med.reserveAntibiotic.name)}</div>
          <span class="status-tag status-pending">${esc(med.reserveAntibiotic.badge)}</span>
        </div>
        <div style="font-size:13px; color:var(--text-muted); margin-top:6px;">${esc(med.reserveAntibiotic.details)}</div>
      </div>

      <details class="card" open>
        <summary style="font-weight:700; cursor:pointer; list-style:none; display:flex; justify-content:space-between; align-items:center;">
          <span>🧰 Комплектация аптечки (ручная отметка: ${kitDone}/${kitTotal})</span>
          <span style="font-size:12px; color:var(--text-soft);">▾</span>
        </summary>
        <div style="margin-top:8px;">
          ${med.kitItems
            .map(
              (item) => `
            <label class="med-check-row ${ms.kit[item.id] ? 'task-done' : ''}">
              <input class="task-check" type="checkbox" data-kit-id="${esc(item.id)}" ${ms.kit[item.id] ? 'checked' : ''} />
              <span class="task-title">${esc(item.label)}</span>
            </label>`
            )
            .join('')}
          <div style="font-size:12px; color:var(--text-soft); margin-top:8px; border-top:1px dashed var(--border); padding-top:8px;">
            ${esc(med.futureNote)}
          </div>
        </div>
      </details>
    `;

    // Привязка обработчиков медицинского блока
    bindCommonActions(container);

    container.querySelectorAll('[data-med-select]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.medSelect;
        if (ms.purchased && ms.selectedPlan && ms.selectedPlan !== key) {
          showToast('Сначала отмените текущий выбор, чтобы переключить препарат');
          return;
        }
        ms.selectedPlan = key;
        saveUserState();
        renderMedical();
        showToast(`Выбран План ${key} (не забудьте отметить покупку после приобретения)`);
      });
    });

    container.querySelectorAll('[data-med-buy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.medBuy;
        ms.selectedPlan = key;
        ms.purchased = true;
        saveUserState();
        renderMedical();
        showToast(`Покупка Плана ${key} отмечена ✓ Альтернативный план переведён в «неактуален»`, 3200);
      });
    });

    container.querySelectorAll('[data-med-reset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if ((ms.purchased || ms.startDate || ms.confirmedScheme) && !confirm('Отменить выбор препарата и сбросить отметку покупки?')) {
          return;
        }
        ms.selectedPlan = null;
        ms.purchased = false;
        ms.agreedWithDoctor = false;
        ms.recipeReceived = false;
        ms.tabletsCount = '';
        ms.startDate = '';
        ms.confirmedScheme = '';
        ms.courseCompleted = false;
        saveUserState();
        renderMedical();
        showToast('Выбор препарата отменён — можно выбрать другой план');
      });
    });

    if (sel) {
      $('medAgreed').addEventListener('change', (e) => {
        ms.agreedWithDoctor = e.target.checked;
        saveUserState();
      });
      $('medRecipe').addEventListener('change', (e) => {
        ms.recipeReceived = e.target.checked;
        saveUserState();
      });
      $('medPurchased').addEventListener('change', (e) => {
        ms.purchased = e.target.checked;
        saveUserState();
        renderMedical();
        showToast(e.target.checked ? `Покупка Плана ${sel} подтверждена ✓` : 'Отметка покупки снята');
      });
      $('medTablets').addEventListener('change', (e) => {
        ms.tabletsCount = e.target.value.trim();
        saveUserState();
      });
      $('medStartDate').addEventListener('change', (e) => {
        ms.startDate = e.target.value;
        saveUserState();
        showToast('Фактическая дата начала сохранена (без авторасчёта графика)');
      });
      $('medConfirmedScheme').addEventListener('change', (e) => {
        ms.confirmedScheme = e.target.value.trim();
        saveUserState();
      });
      $('medCompleted').addEventListener('change', (e) => {
        ms.courseCompleted = e.target.checked;
        saveUserState();
        showToast(e.target.checked ? 'Курс отмечен завершённым ✓' : 'Отметка завершения снята');
      });
    }

    container.querySelectorAll('[data-kit-id]').forEach((cb) => {
      cb.addEventListener('change', () => {
        ms.kit[cb.dataset.kitId] = cb.checked;
        saveUserState();
        renderMedical();
      });
    });
  }

  // ===== ОТРИСОВКА: ВКЛАДКА «ЗАДАЧИ И ПРАВИЛА» =====
  function isTaskDone(t) {
    return userState.tasksDone[t.id] !== undefined ? !!userState.tasksDone[t.id] : !!t.done;
  }

  function renderTasks() {
    renderMedical();
    const tasks = tripData.tasks;
    const undoneUrgent = tasks.filter((t) => t.urgent && !isTaskDone(t)).length;
    const badge = $('tasksNavBadge');
    if (undoneUrgent > 0) {
      badge.textContent = String(undoneUrgent);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    $('tasksContainer').innerHTML = tasks
      .map((t) => {
        const done = isTaskDone(t);
        return `
          <div class="card ${t.urgent && !done ? 'card-warn' : ''} ${done ? 'task-done' : ''}">
            <label class="task-row">
              <input class="task-check" type="checkbox" data-task-id="${esc(t.id)}" ${done ? 'checked' : ''} />
              <div>
                <div style="font-size:11.5px; font-weight:700; color:${t.urgent && !done ? 'var(--danger)' : 'var(--text-soft)'};">${esc(t.due)}</div>
                <div class="task-title" style="font-weight:700;">${esc(t.title)}</div>
                <div style="font-size:13px; color:var(--text-muted); margin-top:2px;">${linkify(t.note)}</div>
              </div>
            </label>
          </div>
        `;
      })
      .join('');

    $('tasksContainer').querySelectorAll('[data-task-id]').forEach((cb) => {
      cb.addEventListener('change', () => {
        userState.tasksDone[cb.dataset.taskId] = cb.checked;
        saveUserState();
        renderTasks();
      });
    });

    $('rulesContainer').innerHTML = tripData.rules
      .map(
        (r, idx) => `
        <details class="card" ${idx === 0 ? 'open' : ''}>
          <summary style="font-weight:700; cursor:pointer; list-style:none; display:flex; justify-content:space-between; align-items:center;">
            <span>${esc(r.country)}</span>
            <span style="font-size:12px; color:var(--text-soft);">▾</span>
          </summary>
          <div style="font-size:13.5px; color:var(--text-muted); margin-top:8px; line-height:1.5; white-space:pre-line;">${linkify(r.text)}</div>
        </details>`
      )
      .join('');
  }

  // ===== ОТРИСОВКА: ВКЛАДКА «СВЯЗЬ И НАСТРОЙКИ» =====
  function renderMore() {
    $('delayPhraseText').textContent = tripData.meta.delayPhraseEn;

    const grouped = {};
    tripData.contacts.forEach((c) => {
      if (!grouped[c.group]) grouped[c.group] = [];
      grouped[c.group].push(c);
    });

    $('contactsContainer').innerHTML = Object.entries(grouped)
      .map(
        ([group, items]) => `
        <div class="card">
          <div style="font-weight:700; margin-bottom:6px; color:var(--primary);">${esc(group)}</div>
          ${items
            .map(
              (c) => `
            <div class="contact-row">
              <div>
                <div style="font-weight:700;">${esc(c.name)}</div>
                <div style="font-size:12px; color:var(--text-soft);">${esc(c.note || '')}</div>
              </div>
              <a class="call-btn" href="tel:${esc(c.phone)}">📞 ${esc(c.display)}</a>
            </div>`
            )
            .join('')}
        </div>`
      )
      .join('');

    updateSyncStatusUI();
  }

  // ===== СИНХРОНИЗАЦИЯ (Облако + Ручной код для жены) =====
  function getSyncCfg() {
    try {
      return JSON.parse(localStorage.getItem(SYNC_CFG_KEY) || 'null');
    } catch (_) {
      return null;
    }
  }

  function updateSyncStatusUI() {
    const cfg = getSyncCfg();
    const el = $('syncStatusText');
    if (cfg && cfg.url) {
      el.innerHTML = `Облачная синхронизация <strong>подключена</strong>. Изменения балансов, оплат и задач автоматически синхронизируются между вашими телефонами при наличии интернета.`;
    } else {
      el.innerHTML = `Облако пока не подключено — все изменения хранятся на телефоне. Вы можете подключить облачную синхронизацию или передать актуальные балансы жене кнопкой «Код для жены».`;
    }
  }

  async function syncPushSilent() {
    const cfg = getSyncCfg();
    if (!cfg || !cfg.url || !navigator.onLine) return;
    try {
      const payload = unlockedVaultPass ? await encryptJson(userState, unlockedVaultPass) : userState;
      const headers = { 'Content-Type': 'application/json' };
      if (cfg.token) headers['Authorization'] = `Bearer ${cfg.token}`;
      await fetch(cfg.url, {
        method: cfg.method || 'PUT',
        headers,
        body: JSON.stringify(payload)
      });
    } catch (_) {}
  }

  async function syncNow() {
    const cfg = getSyncCfg();
    if (!cfg || !cfg.url) {
      showToast('Сначала настройте облако или используйте «Код для жены»');
      return;
    }
    if (!navigator.onLine) {
      showToast('Сейчас нет интернета — работаем в офлайне');
      return;
    }
    try {
      const headers = {};
      if (cfg.token) headers['Authorization'] = `Bearer ${cfg.token}`;
      const resp = await fetch(cfg.url, { headers, cache: 'no-store' });
      if (resp.ok) {
        let remote = await resp.json();
        if (remote && remote.iv && remote.data && unlockedVaultPass) {
          remote = await decryptVaultEnvelope(remote, unlockedVaultPass);
        }
        if (remote && Number(remote.updatedAt || 0) > Number(userState.updatedAt || 0)) {
          userState = { ...createDefaultState(), ...remote };
          saveUserState(false);
          renderAll();
          showToast('Данные обновлены из облака ✅');
          return;
        }
      }
      await syncPushSilent();
      showToast('Синхронизация выполнена ✅');
    } catch (e) {
      showToast('Не удалось синхронизироваться — проверьте сеть');
    }
  }

  function openSyncConfigModal() {
    const cfg = getSyncCfg() || { url: '', token: '' };
    openModal(`
      <h3>Настройка облачной синхронизации</h3>
      <p style="font-size:13px; color:var(--text-muted); margin-top:0;">
        Оба телефона (твой и жены) указывают один адрес и ключ — после этого балансы, оплаты и галочки задач синхронизируются автоматически.
      </p>
      <div class="field">
        <label>URL хранилища</label>
        <input id="scUrl" type="url" value="${esc(cfg.url)}" placeholder="https://..." />
      </div>
      <div class="field">
        <label>Секретный ключ доступа (если требуется)</label>
        <input id="scToken" type="password" value="${esc(cfg.token)}" placeholder="Токен" />
      </div>
      <div class="modal-actions">
        <button class="btn" id="mCancel">Отмена</button>
        <button class="btn btn-primary" id="mSave">Сохранить</button>
      </div>
    `);
    $('mCancel').addEventListener('click', closeModal);
    $('mSave').addEventListener('click', () => {
      const url = ($('scUrl').value || '').trim();
      const token = ($('scToken').value || '').trim();
      if (!url) {
        localStorage.removeItem(SYNC_CFG_KEY);
        showToast('Облако отключено');
      } else {
        localStorage.setItem(SYNC_CFG_KEY, JSON.stringify({ url, token }));
        showToast('Облако подключено ✅');
      }
      closeModal();
      updateSyncStatusUI();
    });
  }

  // ===== ОБЩИЕ ОБРАБОТЧИКИ =====
  function bindCommonActions(root) {
    root.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copy);
          showToast(`Скопировано: ${btn.dataset.copy}`);
        } catch (_) {
          showToast(btn.dataset.copy);
        }
      });
    });
    root.querySelectorAll('[data-open-doc]').forEach((btn) => {
      btn.addEventListener('click', () => openDocument(btn.dataset.openDoc));
    });
    root.querySelectorAll('[data-add-day-note]').forEach((btn) => {
      btn.addEventListener('click', () => openAddDayNoteModal(btn.dataset.addDayNote));
    });
    root.querySelectorAll('[data-del-day-note]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const d = btn.dataset.delDayNote;
        const nid = btn.dataset.noteId;
        if (userState.dayNotes && userState.dayNotes[d]) {
          userState.dayNotes[d] = userState.dayNotes[d].filter((x) => x.id !== nid);
          saveUserState();
          renderPlan();
          showToast('Изменение удалено');
        }
      });
    });
  }

  function renderAll() {
    $('hdrTitle').textContent = tripData.meta.title;
    $('hdrDates').textContent = tripData.meta.dateRange;
    renderPlan();
    renderMoney();
    renderDocs();
    renderTasks();
    renderMore();
  }

  function updateNetworkBadge() {
    const el = $('netBadge');
    if (navigator.onLine) {
      el.textContent = '● Офлайн готов';
      el.classList.remove('is-offline');
    } else {
      el.textContent = '✈️ Авиарежим · Офлайн';
      el.classList.add('is-offline');
    }
  }

  // ===== ЗАПУСК И РАЗБЛОКИРОВКА =====
  async function unpackDecryptedVault(payload, remember) {
    tripData = payload.tripData || payload;
    if (payload.docs && typeof payload.docs === 'object') {
      for (const [docId, item] of Object.entries(payload.docs)) {
        await dbSet('docs', docId, {
          mime: item.mime || 'application/pdf',
          bytes: b64ToBytes(item.b64)
        });
      }
    }
    if (remember) {
      await dbSet('kv', 'cachedTripData', tripData);
      await dbSet('kv', 'cachedVaultVersion', VAULT_VERSION);
    }
    storedDocIds = new Set(await dbKeys('docs'));
    $('lockScreen').classList.add('hidden');
    $('appShell').classList.remove('hidden');
    selectedDay = pickInitialDay();
    renderAll();
  }

  async function init() {
    // Тема
    if (localStorage.getItem(THEME_KEY) === 'dark') {
      document.body.classList.add('dark');
    }

    // Service Worker
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    }

    window.addEventListener('online', updateNetworkBadge);
    window.addEventListener('offline', updateNetworkBadge);
    updateNetworkBadge();
    loadUserState();

    // Навигация
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        $('tab-' + btn.dataset.tab).classList.add('active');
        window.scrollTo({ top: 0, behavior: 'instant' });
      });
    });

    $('planSearch').addEventListener('input', renderPlan);
    $('addPaymentBtn').addEventListener('click', openNewPaymentModal);
    $('toggleUaeTaxi').addEventListener('change', (e) => {
      userState.includeUaeTaxi = e.target.checked;
      saveUserState();
      renderMoney();
    });

    $('themeBtn').addEventListener('click', () => {
      document.body.classList.toggle('dark');
      localStorage.setItem(THEME_KEY, document.body.classList.contains('dark') ? 'dark' : 'light');
    });

    $('syncQuickBtn').addEventListener('click', syncNow);
    $('syncNowBtn').addEventListener('click', syncNow);
    $('syncConfigBtn').addEventListener('click', openSyncConfigModal);

    $('copyPhraseBtn').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(tripData.meta.delayPhraseEn);
        showToast('Фраза скопирована 📋');
      } catch (_) {
        showToast('Скопируйте текст вручную');
      }
    });

    $('exportStateBtn').addEventListener('click', async () => {
      const code = btoa(unescape(encodeURIComponent(JSON.stringify(userState))));
      try {
        await navigator.clipboard.writeText(code);
        showToast('Код состояния скопирован! Отправьте его жене 📋', 3500);
      } catch (_) {
        openModal(`
          <h3>Код состояния для жены</h3>
          <textarea rows="5" style="width:100%;font-size:12px;">${esc(code)}</textarea>
          <button class="btn btn-primary" style="width:100%;margin-top:10px;" id="mOk">Готово</button>
        `);
        $('mOk').addEventListener('click', closeModal);
      }
    });

    $('importStateBtn').addEventListener('click', () => {
      openModal(`
        <h3>Вставить код от мужа / жены</h3>
        <div class="field">
          <label>Вставьте скопированный код состояния</label>
          <textarea id="impCode" rows="4" placeholder="Вставьте сюда…"></textarea>
        </div>
        <div class="modal-actions">
          <button class="btn" id="mCancel">Отмена</button>
          <button class="btn btn-primary" id="mImp">Применить</button>
        </div>
      `);
      $('mCancel').addEventListener('click', closeModal);
      $('mImp').addEventListener('click', () => {
        try {
          const raw = ($('impCode').value || '').trim();
          const parsed = JSON.parse(decodeURIComponent(escape(atob(raw))));
          userState = { ...createDefaultState(), ...parsed };
          saveUserState(false);
          closeModal();
          renderAll();
          showToast('Балансы и отметки обновлены ✅');
        } catch (_) {
          showToast('Неверный код — проверьте, что скопировали целиком');
        }
      });
    });

    $('lockAppBtn').addEventListener('click', async () => {
      if (!hasEncryptedVault) {
        showToast('В режиме без пароля блокировка отключена');
        return;
      }
      await dbSet('kv', 'cachedTripData', null);
      unlockedVaultPass = null;
      location.reload();
    });

    $('resetStateBtn').addEventListener('click', () => {
      if (!confirm('Сбросить все локальные правки балансов и галочек к исходным данным?')) return;
      userState = createDefaultState();
      saveUserState(false);
      renderAll();
      showToast('Правки сброшены');
    });

    $('addDocBtn').addEventListener('click', () => {
      const input = $('addDocInput');
      delete input.dataset.targetDocId;
      input.click();
    });

    $('addDocInput').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const targetId = e.target.dataset.targetDocId;
      const buf = new Uint8Array(await file.arrayBuffer());
      e.target.value = '';

      if (targetId) {
        await dbSet('docs', targetId, { mime: file.type || 'application/pdf', bytes: buf });
        storedDocIds = new Set(await dbKeys('docs'));
        renderDocs();
        showToast('Файл прикреплён в офлайн-сейф ✅');
        return;
      }

      const defaultTitle = file.name.replace(/\.[^.]+$/, '');
      openModal(`
        <h3>Сохранить документ в офлайн</h3>
        <div class="field">
          <label>Название</label>
          <input id="ndTitle" type="text" value="${esc(defaultTitle)}" />
        </div>
        <div class="field">
          <label>Тип документа</label>
          <select id="ndType">
            <option value="Отель">Отель</option>
            <option value="Билет">Билет</option>
            <option value="Виза">Виза</option>
            <option value="Трансфер">Трансфер</option>
            <option value="Страховка">Страховка</option>
            <option value="Медицина">Медицина</option>
          </select>
        </div>
        <div class="field">
          <label>Чей документ</label>
          <select id="ndOwner">
            <option value="shared">Общий</option>
            <option value="denis">Денис</option>
            <option value="nataliia">Наталия</option>
          </select>
        </div>
        <div class="modal-actions">
          <button class="btn" id="mCancel">Отмена</button>
          <button class="btn btn-primary" id="mSaveDoc">Сохранить</button>
        </div>
      `);
      $('mCancel').addEventListener('click', closeModal);
      $('mSaveDoc').addEventListener('click', async () => {
        const id = 'USER_' + Date.now();
        await dbSet('docs', id, { mime: file.type || 'application/pdf', bytes: buf });
        userState.customDocs.push({
          id,
          title: ($('ndTitle').value || '').trim() || defaultTitle,
          type: $('ndType').value,
          owner: $('ndOwner').value,
          day: 'Добавлено с телефона',
          status: 'ready',
          meta: `${(file.size / 1024).toFixed(0)} КБ · сохранено в офлайне`
        });
        saveUserState(false);
        storedDocIds = new Set(await dbKeys('docs'));
        closeModal();
        renderDocs();
        showToast('Файл сохранён в офлайн-сейф ✅');
      });
    });

    $('modalBackdrop').addEventListener('click', (e) => {
      if (e.target === $('modalBackdrop')) closeModal();
    });

    // 1. Сначала проверяем локальный офлайн-кэш — если версия актуальна (или мы офлайн), открываем мгновенно!
    let cached = null;
    let cachedVer = null;
    try {
      cached = await dbGet('kv', 'cachedTripData');
      cachedVer = await dbGet('kv', 'cachedVaultVersion');
    } catch (_) {}
    if (cached && (!navigator.onLine || cachedVer === VAULT_VERSION)) {
      hasEncryptedVault = true;
      await unpackDecryptedVault(cached, false);
      return;
    }

    // 2. Сразу показываем экран входа (чтобы не было белого экрана, пока качаются 29 МБ PDF)
    $('lockScreen').classList.remove('hidden');
    $('lockError').textContent = 'Загрузка офлайн-пакета (29 МБ)…';

    let vaultBuf = null;
    let vaultPromise = (async () => {
      try {
        const resp = await fetch('./vault.enc', { cache: 'no-store' });
        if (!resp.ok) return null;
        const total = Number(resp.headers.get('content-length') || 0);
        if (resp.body && resp.body.getReader && total > 0) {
          const reader = resp.body.getReader();
          const chunks = [];
          let loaded = 0;
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            loaded += value.length;
            const mb = (loaded / 1024 / 1024).toFixed(1);
            const totMb = (total / 1024 / 1024).toFixed(1);
            $('lockError').textContent = `Загрузка документов: ${mb} / ${totMb} МБ…`;
          }
          const merged = new Uint8Array(loaded);
          let off = 0;
          for (const ch of chunks) {
            merged.set(ch, off);
            off += ch.length;
          }
          vaultBuf = merged.buffer;
        } else {
          vaultBuf = await resp.arrayBuffer();
        }
        if (vaultBuf && vaultBuf.byteLength > 44) {
          hasEncryptedVault = true;
          $('lockError').textContent = 'Готово! Введите пароль для открытия.';
          return vaultBuf;
        }
      } catch (_) {}
      return null;
    })();

    const tryUnlock = async () => {
      const pass = $('lockPassword').value;
      if (!pass) {
        $('lockError').textContent = 'Введите пароль';
        return;
      }
      if (!vaultBuf) {
        $('lockError').textContent = 'Дождитесь окончания загрузки документов…';
        await vaultPromise;
      }
      if (!vaultBuf) {
        $('lockError').textContent = 'Не удалось загрузить файл поездки. Проверьте интернет/VPN и обновите страницу.';
        return;
      }
      $('lockError').textContent = 'Расшифровка и сохранение 34 PDF на телефон…';
      try {
        const payload = await decryptBinaryVault(vaultBuf, pass);
        unlockedVaultPass = pass;
        await unpackDecryptedVault(payload, $('lockRemember').checked);
      } catch (_) {
        $('lockError').textContent = 'Неверный пароль. Попробуйте ещё раз.';
      }
    };
    $('lockSubmit').addEventListener('click', tryUnlock);
    $('lockPassword').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') tryUnlock();
    });

    // Если vault.enc нет (локальный режим разработки без шифрования) — открываем trip-data.json
    const loadedVault = await vaultPromise;
    if (!loadedVault) {
      try {
        const resp = await fetch('./trip-data.json');
        if (resp.ok) {
          tripData = await resp.json();
          storedDocIds = new Set(await dbKeys('docs'));
          $('lockScreen').classList.add('hidden');
          $('appShell').classList.remove('hidden');
          selectedDay = pickInitialDay();
          renderAll();
          return;
        }
      } catch (_) {}
      $('lockError').textContent = 'Не удалось загрузить данные. Проверьте интернет или VPN и обновите страницу.';
    }
  }

  init().catch((err) => {
    const el = document.getElementById('lockError');
    if (el) el.textContent = 'Ошибка запуска: ' + (err && err.message ? err.message : String(err));
  });
})();
