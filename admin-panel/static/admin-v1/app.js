/* G-NEURO Server Admin v1 — frontend
 * Работает только через публичный anon-ключ + Supabase Auth (RLS + SECURITY DEFINER RPC).
 * Никаких service_role ключей. Все привилегированные действия — через RPC,
 * которые сами проверяют роль и свежесть MFA на стороне БД.
 */
(function () {
  'use strict';

  var CFG_KEY = 'gneuro.admin.cfg.v1';
  var sb = null;
  var state = {
    cfg: null,
    session: null,
    role: null,
    aal: null,
    view: 'overview',
    nodes: [],
    catalog: [],
    lastLogCommand: null,
    realtimeChannel: null,
    realtimeTimer: null
  };

  /* ---------------- helpers ---------------- */
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined && txt !== null) n.textContent = String(txt);
    return n;
  }
  function esc(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function show(id) { $(id).classList.remove('hidden'); }
  function hide(id) { $(id).classList.add('hidden'); }
  function showScreen(which) {
    ['setup', 'login', 'mfa', 'app'].forEach(function (s) {
      if (s === which) show(s); else hide(s);
    });
  }
  var toastTimer = null;
  function toast(msg, kind) {
    var t = $('toast');
    t.textContent = msg;
    t.className = 'toast ' + (kind || '');
    show('toast');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { hide('toast'); }, 4200);
  }
  function errBox(id, msg) {
    var b = $(id);
    if (!msg) { hide(id); return; }
    b.textContent = msg;
    show(id);
  }
  function fmtDate(v) {
    if (!v) return '—';
    var d = new Date(v);
    if (isNaN(d.getTime())) return String(v);
    return d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' });
  }
  function fmtAgo(v) {
    if (!v) return '—';
    var d = new Date(v).getTime();
    if (isNaN(d)) return '—';
    var s = Math.floor((Date.now() - d) / 1000);
    if (s < 60) return s + ' с назад';
    if (s < 3600) return Math.floor(s / 60) + ' мин назад';
    if (s < 86400) return Math.floor(s / 3600) + ' ч назад';
    return Math.floor(s / 86400) + ' дн назад';
  }
  function metricChart(rows, key, label) {
    var values = (rows || []).slice().reverse().map(function (r) {
      if (r[key] === null || r[key] === undefined || r[key] === '') return null;
      var v = Number(r[key]);
      return Number.isFinite(v) ? Math.max(0, Math.min(100, v)) : null;
    }).filter(function (v) { return v !== null; });
    var wrap = el('div', 'metric-chart');
    var head = el('div', 'kv');
    head.appendChild(el('span', null, label));
    head.appendChild(el('span', null, values.length ? values[values.length - 1].toFixed(1) + '%' : 'нет данных'));
    wrap.appendChild(head);
    if (!values.length) {
      wrap.appendChild(el('div', 'empty', 'Исторических значений пока нет.'));
      return wrap;
    }
    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 640 100');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', label);
    var points = values.map(function (v, i) {
      var x = values.length === 1 ? 320 : (i / (values.length - 1)) * 620 + 10;
      var y = 90 - (v / 100) * 80;
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    var line = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
    line.setAttribute('points', points);
    line.setAttribute('fill', 'none');
    line.setAttribute('stroke', 'currentColor');
    line.setAttribute('stroke-width', '3');
    line.setAttribute('stroke-linecap', 'round');
    line.setAttribute('stroke-linejoin', 'round');
    svg.appendChild(line);
    wrap.appendChild(svg);
    return wrap;
  }

  function pill(v) {
    var s = String(v || '').toLowerCase();
    return '<span class="pill ' + esc(s) + '">' + esc(v || '—') + '</span>';
  }
  function shortId(v) { return v ? String(v).slice(0, 8) : '—'; }

  /* ---------------- config ---------------- */
  function loadCfg() {
    try { return JSON.parse(localStorage.getItem(CFG_KEY) || 'null'); } catch (e) { return null; }
  }
  function saveCfg(c) { localStorage.setItem(CFG_KEY, JSON.stringify(c)); }
  function clearCfg() { localStorage.removeItem(CFG_KEY); }

  function isPublicAnonKey(key) {
    if (/^sb_publishable_[A-Za-z0-9_-]{20,}$/.test(key)) return true;
    var parts = key.split('.');
    if (parts.length !== 3 || !/^eyJ/.test(parts[0])) return false;
    try {
      var payload = parts[1].replace(/-/g, '+').replace(/_/g, '/');
      while (payload.length % 4) payload += '=';
      var claims = JSON.parse(atob(payload));
      return claims && claims.role === 'anon';
    } catch (e) {
      return false;
    }
  }

  function initClient(cfg) {
    if (!window.supabase || !window.supabase.createClient) {
      throw new Error('Библиотека supabase-js не загрузилась. Проверьте доступ к CDN.');
    }
    sb = window.supabase.createClient(cfg.url, cfg.key, {
      auth: { persistSession: true, autoRefreshToken: true, detectSessionInUrl: false }
    });
  }

  /* ---------------- rpc wrapper ---------------- */
  function rpc(name, args) {
    return sb.rpc(name, args || {}).then(function (res) {
      if (res.error) {
        var m = res.error.message || 'rpc_error';
        var e = new Error(m);
        e.code = res.error.code;
        throw e;
      }
      return res.data;
    });
  }
  function q(table, build) {
    var b = sb.from(table).select('*');
    if (build) b = build(b);
    return b.then(function (res) {
      if (res.error) throw new Error(res.error.message);
      return res.data || [];
    });
  }

  /* ---------------- auth flow ---------------- */
  function boot() {
    state.cfg = loadCfg();
    if (!state.cfg || !state.cfg.url || !state.cfg.key) {
      $('setupUrl').value = 'https://ngqrbtmlqjoffnvgstcq.supabase.co';
      showScreen('setup');
      return;
    }
    try {
      initClient(state.cfg);
    } catch (e) {
      errBox('setupErr', e.message);
      showScreen('setup');
      return;
    }
    $('loginProject').textContent = state.cfg.url.replace(/^https?:\/\//, '');
    sb.auth.getSession().then(function (r) {
      var s = r.data && r.data.session;
      if (s) { state.session = s; afterLogin(); }
      else showScreen('login');
    });
  }

  function afterLogin() {
    sb.auth.getUser().then(function (r) {
      var u = r.data && r.data.user;
      if (!u) { showScreen('login'); return; }
      $('whoEmail').textContent = u.email || u.id;
      checkMfa();
    });
  }

  function checkMfa() {
    sb.auth.mfa.getAuthenticatorAssuranceLevel().then(function (r) {
      if (r.error || !r.data ||
          ['aal1', 'aal2'].indexOf(r.data.currentLevel) === -1 ||
          ['aal1', 'aal2'].indexOf(r.data.nextLevel) === -1) {
        state.aal = 'aal1';
        showScreen('mfa');
        $('mfaTitle').textContent = 'Не удалось проверить MFA';
        $('mfaSub').textContent = 'Панель заблокирована до успешной проверки. Обновите страницу и повторите вход.';
        hide('mfaEnroll');
        $('mfaBtn').disabled = true;
        $('mfaBtn').dataset.mode = 'blocked';
        return;
      }
      var cur = r.data.currentLevel;
      var next = r.data.nextLevel;
      state.aal = cur;
      if (next === 'aal2' && cur !== 'aal2') {
        // есть подтверждённый фактор — нужен код
        showScreen('mfa');
        $('mfaTitle').textContent = 'Двухфакторная проверка';
        $('mfaSub').textContent = 'Введите 6-значный код из приложения-аутентификатора.';
        hide('mfaEnroll');
        $('mfaBtn').dataset.mode = 'challenge';
        $('mfaCode').value = '';
        $('mfaCode').focus();
        return;
      }
      if (next === 'aal1' && cur === 'aal1') {
        // факторов нет — предложить включить TOTP
        showScreen('mfa');
        $('mfaTitle').textContent = 'Включите двухфакторную защиту';
        $('mfaSub').textContent = 'Без TOTP привилегированные действия (команды, роли, узлы) будут отклонены базой.';
        startEnroll();
        return;
      }
      enterApp();
    });
  }

  function startEnroll() {
    show('mfaEnroll');
    $('mfaBtn').dataset.mode = 'enroll';
    $('mfaQr').textContent = 'Проверяем существующие факторы…';
    $('mfaSecret').textContent = '';
    errBox('mfaErr', '');

    // Recover from an interrupted enrollment: remove only the unverified
    // TOTP factor created by this panel. Never remove verified factors.
    sb.auth.mfa.listFactors().then(function (listed) {
      if (listed.error) throw new Error(listed.error.message);
      var factors = listed.data && listed.data.totp ? listed.data.totp : [];
      var verified = factors.filter(function (f) { return f.status === 'verified'; })[0];
      if (verified) {
        state.enrollId = null;
        hide('mfaEnroll');
        $('mfaTitle').textContent = 'Двухфакторная проверка';
        $('mfaSub').textContent = 'Найден подтверждённый TOTP. Введите 6-значный код из приложения-аутентификатора.';
        $('mfaBtn').dataset.mode = 'challenge';
        $('mfaCode').value = '';
        $('mfaCode').focus();
        return null;
      }
      var stale = factors.filter(function (f) {
        return f.status !== 'verified' && f.friendly_name === 'G-NEURO Admin';
      });
      return stale.reduce(function (chain, factor) {
        return chain.then(function () {
          return sb.auth.mfa.unenroll({ factorId: factor.id }).then(function (removed) {
            if (removed.error) throw new Error(removed.error.message);
          });
        });
      }, Promise.resolve()).then(function () { return true; });
    }).then(function (shouldEnroll) {
      if (!shouldEnroll) return;
      return sb.auth.mfa.enroll({ factorType: 'totp', friendlyName: 'G-NEURO Admin' }).then(function (r) {
        if (r.error) throw new Error(r.error.message);
        var d = r.data;
        state.enrollId = d.id;
        var qr = d.totp && (d.totp.qr_code || d.totp.qr_code_svg);
        $('mfaSecret').textContent = (d.totp && d.totp.secret) || '—';
        $('mfaQr').textContent = '';
        if (typeof qr === 'string' && qr.trim()) {
          var rawQr = qr.trim();
          var qrSrc = null;
          if (/^(?:<\\?xml[\\s\\S]*?\\s*)?<svg[\\s>]/i.test(rawQr)) {
            qrSrc = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(rawQr);
          } else if (/^data:image\\/(?:svg\\+xml|png)(?:;[^,]*)?,/i.test(rawQr)) {
            qrSrc = rawQr;
          }
          if (qrSrc) {
            var img = document.createElement('img');
            img.alt = 'QR для настройки TOTP';
            img.onerror = function () {
              $('mfaQr').textContent = 'QR не удалось отобразить. Используйте секрет ниже для ручной настройки.';
            };
            img.src = qrSrc;
            $('mfaQr').appendChild(img);
          } else {
            $('mfaQr').textContent = 'QR получен в неизвестном формате. Используйте секрет ниже для ручной настройки.';
          }
        } else {
          $('mfaQr').textContent = 'QR не получен. Используйте секрет ниже для ручной настройки.';
        }
        $('mfaCode').value = '';
        $('mfaCode').focus();
      });
    }).catch(function (e) {
      $('mfaQr').textContent = '';
      errBox('mfaErr', 'Не удалось подготовить TOTP: ' + (e.message || String(e)));
    });
  }

  function submitMfa() {
    var code = ($('mfaCode').value || '').trim();
    errBox('mfaErr', '');
    if (!/^\d{6}$/.test(code)) { errBox('mfaErr', 'Код должен состоять из 6 цифр.'); return; }
    var mode = $('mfaBtn').dataset.mode;
    $('mfaBtn').disabled = true;

    var p;
    if (mode === 'enroll') {
      p = sb.auth.mfa.challengeAndVerify({ factorId: state.enrollId, code: code });
    } else {
      p = sb.auth.mfa.listFactors().then(function (r) {
        if (r.error) throw new Error(r.error.message);
        var totp = (r.data.totp || []).filter(function (f) { return f.status === 'verified'; })[0];
        if (!totp) throw new Error('Подтверждённый TOTP-фактор не найден.');
        return sb.auth.mfa.challengeAndVerify({ factorId: totp.id, code: code });
      });
    }
    Promise.resolve(p).then(function (r) {
      $('mfaBtn').disabled = false;
      if (r && r.error) { errBox('mfaErr', r.error.message); return; }
      toast('Двухфакторная проверка пройдена', 'good');
      enterApp();
    }).catch(function (e) {
      $('mfaBtn').disabled = false;
      errBox('mfaErr', e.message || String(e));
    });
  }

  function enterApp() {
    showScreen('app');
    loadRole().then(function () {
      startRealtime();
      render();
    });
  }

  function loadRole() {
    return rpc('get_my_role').then(function (d) {
      state.role = (d && d.role) || null;
    }).catch(function () {
      state.role = null;
    }).then(function () {
      return sb.auth.mfa.getAuthenticatorAssuranceLevel().then(function (r) {
        state.aal = (r.data && r.data.currentLevel) || 'aal1';
      }).catch(function () { state.aal = 'aal1'; });
    }).then(function () {
      var rb = $('roleBadge');
      rb.textContent = state.role || 'нет роли';
      rb.className = 'badge ' + (state.role || '');
      var mb = $('mfaBadge');
      mb.textContent = state.aal === 'aal2' ? 'MFA' : 'без MFA';
      mb.className = 'badge ' + (state.aal === 'aal2' ? 'aal2' : 'aal1');
    });
  }

  function logout() {
    if (state.realtimeChannel) {
      sb.removeChannel(state.realtimeChannel);
      state.realtimeChannel = null;
    }
    if (state.realtimeTimer) {
      clearTimeout(state.realtimeTimer);
      state.realtimeTimer = null;
    }
    sb.auth.signOut().then(function () {
      state.session = null; state.role = null;
      showScreen('login');
    });
  }

  function queueLiveRefresh() {
    if (state.view !== 'overview' && state.view !== 'telemetry') return;
    if (state.realtimeTimer) clearTimeout(state.realtimeTimer);
    state.realtimeTimer = setTimeout(function () {
      state.realtimeTimer = null;
      render();
    }, 1200);
  }

  function startRealtime() {
    if (!sb || !state.session || !state.role) return;
    if (state.realtimeChannel) sb.removeChannel(state.realtimeChannel);
    state.realtimeChannel = sb.channel('gneuro-admin-live')
      .on('postgres_changes', { event: '*', schema: 'public', table: 'node_live' }, queueLiveRefresh)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'services' }, queueLiveRefresh)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'command_events' }, queueLiveRefresh)
      .subscribe(function (status) {
        if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          banner('Realtime недоступен. Используйте кнопку «Обновить».', 'warn');
        }
      });
  }

  /* ---------------- navigation ---------------- */
  var TITLES = {
    overview: 'Обзор', nodes: 'Узлы', commands: 'Команды', logs: 'Логи',
    telemetry: 'Телеметрия', roles: 'Роли и доступ', audit: 'Аудит', channel: 'Канал агентов'
  };

  function setView(v) {
    state.view = v;
    $('viewTitle').textContent = TITLES[v] || v;
    Array.prototype.forEach.call(document.querySelectorAll('.nav-item'), function (b) {
      b.classList.toggle('active', b.dataset.view === v);
    });
    render();
  }

  function render() {
    var c = $('content');
    c.innerHTML = '';
    hide('banner');
    var fn = VIEWS[state.view];
    if (!fn) return;
    try {
      fn(c);
    } catch (e) {
      c.appendChild(el('div', 'err', e.message || String(e)));
    }
  }

  function banner(msg, kind) {
    var b = $('banner');
    b.textContent = msg;
    b.className = 'banner ' + (kind || 'warn');
    show('banner');
  }

  function needRole(min, c) {
    var order = { viewer: 1, admin: 2, owner: 3 };
    var have = order[state.role] || 0;
    if (have < (order[min] || 0)) {
      c.appendChild(el('div', 'err',
        'Недостаточно прав: требуется роль «' + min + '», у вас «' + (state.role || 'нет') + '».'));
      return false;
    }
    return true;
  }

  /* ---------------- views ---------------- */
  var VIEWS = {};

  VIEWS.overview = function (c) {
    var g = el('div', 'grid g4');
    c.appendChild(g);

    function statCard(label, value, sub) {
      var d = el('div', 'card');
      d.appendChild(el('h3', null, label));
      var s = el('div', 'stat', value);
      if (sub) s.appendChild(el('small', null, sub));
      d.appendChild(s);
      return d;
    }

    var counts = { nodes: '—', commands: '—', messages: '—', audit: '—' };
    g.appendChild(statCard('Роль', state.role || 'нет', 'MFA: ' + (state.aal === 'aal2' ? 'пройдена' : 'не пройдена')));
    var cNodes = statCard('Узлы', '…', 'зарегистрировано');
    var cCmds = statCard('Команды', '…', 'всего');
    var cMsgs = statCard('Сообщения', '…', 'канал агентов');
    g.appendChild(cNodes); g.appendChild(cCmds); g.appendChild(cMsgs);

    var info = el('div', 'card');
    info.appendChild(el('h3', null, 'Проект'));
    var kv = el('div');
    [['URL', state.cfg.url], ['Роль', state.role || '—'], ['AAL', state.aal || '—']].forEach(function (p) {
      var r = el('div', 'kv');
      r.appendChild(el('span', null, p[0]));
      r.appendChild(el('span', null, p[1]));
      kv.appendChild(r);
    });
    info.appendChild(kv);
    c.appendChild(el('div', 'grid g2')).appendChild(info);

    var recent = el('div', 'card');
    recent.appendChild(el('h3', null, 'Последние команды'));
    var box = el('div');
    recent.appendChild(box);
    c.appendChild(recent);

    Promise.all([
      rpc('get_nodes', {}).catch(function () { return []; }),
      rpc('get_recent_commands', { p_limit: 200 }).catch(function () { return []; }),
      rpc('get_agent_messages', { p_thread_key: 'orchestrator-admin-panel', p_limit: 100 }).catch(function () { return []; }),
      Promise.resolve([])
    ]).then(function (r) {
      cNodes.querySelector('.stat').firstChild.nodeValue = String(r[0].length);
      cCmds.querySelector('.stat').firstChild.nodeValue = String(r[1].length);
      cMsgs.querySelector('.stat').firstChild.nodeValue = String(r[2].length);
      if (!r[1].length) { box.appendChild(el('div', 'empty', 'Команд пока нет.')); return; }
      var t = el('table');
      t.innerHTML = '<thead><tr><th>Команда</th><th>Статус</th><th>Создана</th><th>Узел</th></tr></thead>';
      var tb = el('tbody');
      r[1].slice(0, 8).forEach(function (x) {
        var tr = el('tr');
        tr.innerHTML = '<td class="mono">' + esc(x.command) + '</td><td>' + pill(x.status) +
          '</td><td class="mono">' + esc(fmtDate(x.created_at)) + '</td><td class="mono">' + esc(shortId(x.node_id)) + '</td>';
        tb.appendChild(tr);
      });
      t.appendChild(tb);
      box.appendChild(t);
    });
  };

  VIEWS.nodes = function (c) {
    var list = el('div', 'card');
    list.appendChild(el('h3', null, 'Зарегистрированные узлы'));
    var box = el('div');
    list.appendChild(box);
    c.appendChild(list);

    if (state.role === 'owner') {
      var reg = el('div', 'card');
      reg.appendChild(el('h3', null, 'Зарегистрировать узел'));
      var row = el('div', 'row');
      var f1 = el('div', 'field');
      f1.appendChild(el('label', null, 'Имя узла'));
      var inName = el('input'); inName.placeholder = 'sysserv-01'; inName.maxLength = 80;
      f1.appendChild(inName);
      var f2 = el('div', 'field');
      f2.appendChild(el('label', null, 'agent_user_id (uuid подтверждённого пользователя)'));
      var inUid = el('input'); inUid.placeholder = '00000000-0000-0000-0000-000000000000';
      f2.appendChild(inUid);
      var btn = el('button', 'btn primary', 'Зарегистрировать');
      btn.style.width = 'auto'; btn.style.marginTop = '0';
      row.appendChild(f1); row.appendChild(f2); row.appendChild(btn);
      reg.appendChild(row);
      reg.appendChild(el('p', 'hint', 'Требуется свежая MFA (aal2, подтверждение < 5 мин). Идентичность агента узла должна быть отдельной — не совпадать с ролью или access agent.'));
      c.appendChild(reg);

      btn.onclick = function () {
        btn.disabled = true;
        rpc('owner_register_node', { p_agent_user_id: inUid.value.trim(), p_name: inName.value.trim() })
          .then(function (id) { toast('Узел создан: ' + shortId(id), 'good'); render(); })
          .catch(function (e) { toast(e.message, 'bad'); })
          .then(function () { btn.disabled = false; });
      };
    }

    rpc('get_nodes', {}).then(function (rows) {
      state.nodes = rows;
      if (!rows.length) { box.appendChild(el('div', 'empty', 'Узлов нет. Зарегистрируйте первый.')); return; }
      var t = el('table');
      t.innerHTML = '<thead><tr><th>Имя</th><th>ID</th><th>Агент</th><th>Вкл</th><th>Последняя связь</th><th></th></tr></thead>';
      var tb = el('tbody');
      rows.forEach(function (n) {
        var tr = el('tr');
        tr.innerHTML = '<td>' + esc(n.name) + '</td><td class="mono">' + esc(shortId(n.id)) +
          '</td><td class="mono">' + esc(shortId(n.agent_user_id)) + '</td><td>' + (n.enabled ? 'да' : 'нет') +
          '</td><td class="mono">' + esc(fmtAgo(n.last_seen_at)) + '</td><td></td>';
        var td = tr.lastChild;
        if (state.role === 'owner') {
          var b = el('button', 'btn small ' + (n.enabled ? 'danger' : ''), n.enabled ? 'Отключить' : 'Включить');
          b.onclick = function () {
            b.disabled = true;
            rpc('owner_set_node_enabled', { p_node: n.id, p_enabled: !n.enabled })
              .then(function () { toast('Состояние узла изменено', 'good'); render(); })
              .catch(function (e) { toast(e.message, 'bad'); b.disabled = false; });
          };
          td.appendChild(b);
        }
        tb.appendChild(tr);
      });
      t.appendChild(tb);
      box.appendChild(t);
    }).catch(function (e) {
      box.appendChild(el('div', 'err', e.message));
    });
  };

  VIEWS.commands = function (c) {
    if (!needRole('admin', c)) return;
    var cat = el('div', 'card');
    cat.appendChild(el('h3', null, 'Каталог команд'));
    var catBox = el('div');
    cat.appendChild(catBox);
    c.appendChild(cat);

    var form = el('div', 'card');
    form.appendChild(el('h3', null, 'Отправить команду'));
    var row = el('div', 'row');
    var fNode = el('div', 'field');
    fNode.appendChild(el('label', null, 'Узел'));
    var selNode = el('select');
    fNode.appendChild(selNode);
    var fCmd = el('div', 'field');
    fCmd.appendChild(el('label', null, 'Команда'));
    var selCmd = el('select');
    fCmd.appendChild(selCmd);
    var fSvc = el('div', 'field');
    fSvc.appendChild(el('label', null, 'Сервис (для service_* / logs_tail)'));
    var inSvc = el('input'); inSvc.placeholder = 'gneuro-api';
    fSvc.appendChild(inSvc);
    var fLines = el('div', 'field');
    fLines.appendChild(el('label', null, 'Строк (logs_tail)'));
    var inLines = el('input'); inLines.type = 'number'; inLines.value = '100'; inLines.min = '1'; inLines.max = '200';
    fLines.appendChild(inLines);
    row.appendChild(fNode); row.appendChild(fCmd); row.appendChild(fSvc); row.appendChild(fLines);
    form.appendChild(row);
    var send = el('button', 'btn primary', 'Отправить');
    send.style.width = 'auto';
    form.appendChild(send);
    form.appendChild(el('p', 'hint', 'Команды с политикой admin_mfa / owner_mfa требуют подтверждения с свежей MFA. Отправка создаёт запись в очереди узла.'));
    c.appendChild(form);

    var recent = el('div', 'card');
    recent.appendChild(el('h3', null, 'Очередь и история'));
    var recBox = el('div');
    recent.appendChild(recBox);
    c.appendChild(recent);

    Promise.all([
      q('command_catalog', function (b) { return b.order('command'); }),
      rpc('get_nodes', {})
    ]).then(function (r) {
      state.catalog = r[0];
      state.nodes = r[1];
      if (!r[0].length) catBox.appendChild(el('div', 'empty', 'Каталог пуст.'));
      else {
        var t = el('table');
        t.innerHTML = '<thead><tr><th>Команда</th><th>Описание</th><th>Риск</th><th>Мин. роль</th><th>Подтверждение</th><th>Таймаут</th><th>Вкл</th></tr></thead>';
        var tb = el('tbody');
        r[0].forEach(function (x) {
          var tr = el('tr');
          tr.innerHTML = '<td class="mono">' + esc(x.command) + '</td><td>' + esc(x.description) +
            '</td><td>' + pill(x.risk_level) + '</td><td class="mono">' + esc(x.min_role) +
            '</td><td class="mono">' + esc(x.confirmation_policy) + '</td><td class="mono">' + esc(x.max_runtime_seconds) + ' с</td><td>' + (x.enabled ? 'да' : 'нет') + '</td>';
          tb.appendChild(tr);
        });
        t.appendChild(tb);
        catBox.appendChild(t);
      }
      r[0].forEach(function (x) {
        var o = el('option', null, x.command + (x.enabled ? '' : ' (выкл)'));
        o.value = x.command; o.disabled = !x.enabled; selCmd.appendChild(o);
      });
      if (!r[1].length) {
        var o = el('option', null, '— нет узлов —'); o.value = ''; selNode.appendChild(o);
      }
      r[1].forEach(function (n) {
        var o = el('option', null, n.name + (n.enabled ? '' : ' (выкл)'));
        o.value = n.id; selNode.appendChild(o);
      });
    });

    send.onclick = function () {
      var node = selNode.value, cmd = selCmd.value;
      if (!node) { toast('Сначала зарегистрируйте узел', 'bad'); return; }
      var args = {};
      if (cmd === 'logs_tail') {
        args.service = inSvc.value.trim();
        args.lines = parseInt(inLines.value, 10) || 100;
      } else if (cmd && cmd.indexOf('service_') === 0) {
        args.service = inSvc.value.trim();
      } else if (cmd === 'update_and_restart_api') {
        toast('Для этой команды нужен release_id — используйте API/CLI', 'bad'); return;
      }
      send.disabled = true;
      rpc('submit_command', { p_node: node, p_command: cmd, p_args: args })
        .then(function (d) {
          toast('Команда ' + shortId(d.command_id) + ' → ' + d.status, 'good');
          if (d.requires_confirmation) {
            toast('Требуется подтверждение: ' + shortId(d.command_id), '');
          }
          render();
        })
        .catch(function (e) { toast(e.message, 'bad'); })
        .then(function () { send.disabled = false; });
    };

    loadRecentCommands(recBox);
  };

  function loadRecentCommands(box) {
    rpc('get_recent_commands', { p_limit: 50 }).then(function (rows) {
      box.innerHTML = '';
      if (!rows.length) { box.appendChild(el('div', 'empty', 'Команд нет.')); return; }
      var t = el('table');
      t.innerHTML = '<thead><tr><th>ID</th><th>Команда</th><th>Статус</th><th>Создана</th><th>Истекает</th><th></th></tr></thead>';
      var tb = el('tbody');
      rows.forEach(function (x) {
        var tr = el('tr');
        tr.innerHTML = '<td class="mono">' + esc(shortId(x.id)) + '</td><td class="mono">' + esc(x.command) +
          '</td><td>' + pill(x.status) + '</td><td class="mono">' + esc(fmtDate(x.created_at)) +
          '</td><td class="mono">' + esc(fmtDate(x.expires_at)) + '</td><td></td>';
        var td = tr.lastChild;
        if (x.status === 'awaiting_confirmation') {
          var b = el('button', 'btn small', 'Подтвердить');
          b.onclick = function () { confirmFlow(x.id, b); };
          td.appendChild(b);
        }
        if (x.status === 'awaiting_confirmation' || x.status === 'pending') {
          var cb = el('button', 'btn small danger', 'Отменить');
          cb.style.marginLeft = '6px';
          cb.onclick = function () {
            cb.disabled = true;
            rpc('cancel_command', { p_command_id: x.id })
              .then(function () { toast('Отменено', 'good'); loadRecentCommands(box); })
              .catch(function (e) { toast(e.message, 'bad'); cb.disabled = false; });
          };
          td.appendChild(cb);
        }
        tb.appendChild(tr);
      });
      t.appendChild(tb);
      box.appendChild(t);
    }).catch(function (e) {
      box.innerHTML = '';
      box.appendChild(el('div', 'err', e.message));
    });
  }

  function confirmFlow(id, btn) {
    btn.disabled = true;
    rpc('get_command_confirmation', { p_command_id: id }).then(function (d) {
      var ok = window.confirm(
        'Подтвердить команду?\n\n' + d.command + '\nУзел: ' + d.node_id +
        '\nАргументы: ' + JSON.stringify(d.args || {}) +
        '\nПолитика: ' + d.confirmation_policy +
        '\nFingerprint: ' + d.fingerprint.slice(0, 16) + '…'
      );
      if (!ok) { btn.disabled = false; return; }
      return rpc('confirm_command', { p_command_id: id, p_expected_fingerprint: d.fingerprint })
        .then(function (r) { toast('Подтверждено → ' + r.status, 'good'); render(); });
    }).catch(function (e) {
      toast(e.message, 'bad');
      btn.disabled = false;
    });
  }

  VIEWS.logs = function (c) {
    if (!needRole('admin', c)) return;
    var card = el('div', 'card');
    card.appendChild(el('h3', null, 'Логи сервиса'));
    var row = el('div', 'row');
    var f1 = el('div', 'field');
    f1.appendChild(el('label', null, 'Узел'));
    var selNode = el('select'); f1.appendChild(selNode);
    var f2 = el('div', 'field');
    f2.appendChild(el('label', null, 'Сервис'));
    var inSvc = el('input'); inSvc.placeholder = 'gneuro-api'; f2.appendChild(inSvc);
    var f3 = el('div', 'field');
    f3.appendChild(el('label', null, 'Строк'));
    var inLines = el('input'); inLines.type = 'number'; inLines.value = '100'; inLines.min = '1'; inLines.max = '200';
    f3.appendChild(inLines);
    var btn = el('button', 'btn primary', 'Запросить');
    btn.style.width = 'auto'; btn.style.marginTop = '0';
    row.appendChild(f1); row.appendChild(f2); row.appendChild(f3); row.appendChild(btn);
    card.appendChild(row);
    card.appendChild(el('p', 'hint', 'logs_tail — команда только на чтение, без подтверждения. Сервис должен быть в allowlist узла. Результат появится после выполнения узлом.'));
    var out = el('pre', 'out', '—');
    card.appendChild(out);
    c.appendChild(card);

    rpc('get_nodes', {}).then(function (rows) {
      if (!rows.length) { var o = el('option', null, '— нет узлов —'); o.value = ''; selNode.appendChild(o); return; }
      rows.forEach(function (n) { var o = el('option', null, n.name); o.value = n.id; selNode.appendChild(o); });
    });

    btn.onclick = function () {
      var node = selNode.value;
      if (!node) { toast('Нет узлов', 'bad'); return; }
      btn.disabled = true;
      out.textContent = 'Отправка…';
      rpc('submit_command', {
        p_node: node, p_command: 'logs_tail',
        p_args: { service: inSvc.value.trim(), lines: parseInt(inLines.value, 10) || 100 }
      }).then(function (d) {
        state.lastLogCommand = d.command_id;
        out.textContent = 'Команда ' + d.command_id + ' создана (' + d.status + ').\nОжидание выполнения узлом…';
        pollLog(d.command_id, out, 0);
      }).catch(function (e) {
        out.textContent = 'Ошибка: ' + e.message;
      }).then(function () { btn.disabled = false; });
    };
  };

  function pollLog(id, out, n) {
    if (n > 28) { out.textContent += '\n\nУзел не ответил за отведённое время (70 с).'; return; }
    rpc('get_command_status', { p_command_id: id }).then(function (s) {
      if (s.status === 'done') {
        return rpc('get_command_output', { p_command_id: id }).then(function (o) {
          var r = o.result || {};
          out.textContent = typeof r === 'string' ? r : JSON.stringify(r, null, 2);
        });
      }
      if (s.status === 'failed' || s.status === 'expired' || s.status === 'cancelled' || s.status === 'interrupted') {
        out.textContent = 'Команда завершилась со статусом: ' + s.status + (s.error_code ? ' (' + s.error_code + ')' : '');
        return;
      }
      out.textContent = 'Статус: ' + s.status + ' — ожидание…';
      setTimeout(function () { pollLog(id, out, n + 1); }, 2500);
    }).catch(function (e) {
      out.textContent = 'Ошибка: ' + e.message;
    });
  }

  VIEWS.telemetry = function (c) {
    var card = el('div', 'card');
    card.appendChild(el('h3', null, 'Историческая телеметрия'));
    var row = el('div', 'row');
    var field = el('div', 'field');
    field.appendChild(el('label', null, 'Период'));
    var range = el('select');
    [['1h', '1 час'], ['24h', '24 часа'], ['7d', '7 дней']].forEach(function (item) {
      var option = el('option', null, item[1]);
      option.value = item[0];
      range.appendChild(option);
    });
    range.value = '24h';
    field.appendChild(range);
    var refresh = el('button', 'btn ghost', 'Обновить');
    refresh.style.width = 'auto';
    row.appendChild(field);
    row.appendChild(refresh);
    card.appendChild(row);
    card.appendChild(el('p', 'hint', 'Текущие показатели обновляются через Realtime. История запрашивается из metrics; период 7 дней использует равномерную выборку до 1 440 точек.'));
    c.appendChild(card);

    var nodesBox = el('div');
    nodesBox.style.marginTop = '14px';
    c.appendChild(nodesBox);

    function loadNodes() {
      nodesBox.innerHTML = '';
      nodesBox.appendChild(el('div', 'empty', 'Загрузка узлов и метрик…'));
      var windows = { '1h': 3600000, '24h': 86400000, '7d': 604800000 };
      var since = new Date(Date.now() - windows[range.value]).toISOString();
      rpc('get_nodes', {}).then(function (nodes) {
        nodesBox.innerHTML = '';
        if (!nodes.length) {
          nodesBox.appendChild(el('div', 'empty', 'Узлов нет. Сначала зарегистрируйте узел.'));
          return;
        }
        nodes.forEach(function (n) {
          var nodeCard = el('div', 'card');
          nodeCard.style.marginBottom = '14px';
          nodeCard.appendChild(el('h3', null, n.name));
          var body = el('div', 'grid g2');
          nodeCard.appendChild(body);
          nodesBox.appendChild(nodeCard);

          Promise.all([
            rpc('get_node_status', { p_node: n.id }),
            rpc('get_node_metrics', { p_node: n.id, p_since: since, p_limit: 1440 })
          ]).then(function (result) {
            var status = result[0] || {};
            var live = status.live || {};
            var current = el('div', 'card');
            current.appendChild(el('h3', null, 'Текущее состояние'));
            [
              ['CPU', live.cpu_percent, '%'],
              ['RAM', live.mem_percent, '%'],
              ['Диск', live.disk_percent, '%'],
              ['Батарея', live.battery_percent, '%'],
              ['Температура', live.battery_temp_c, '°C']
            ].forEach(function (p) {
              var line = el('div', 'kv');
              line.appendChild(el('span', null, p[0]));
              line.appendChild(el('span', null, p[1] === null || p[1] === undefined ? '—' : (Math.round(p[1] * 10) / 10) + p[2]));
              current.appendChild(line);
            });
            var seen = live.received_at || n.last_seen_at;
            var online = seen && (Date.now() - new Date(seen).getTime() <= 30000);
            var connection = el('div', 'kv');
            connection.appendChild(el('span', null, 'Связь'));
            connection.appendChild(el('span', null, online ? 'online · ' + fmtAgo(seen) : 'offline · ' + fmtAgo(seen)));
            current.appendChild(connection);
            body.appendChild(current);

            var chartCard = el('div', 'card');
            chartCard.appendChild(el('h3', null, 'История · ' + range.options[range.selectedIndex].text));
            var metrics = Array.isArray(result[1]) ? result[1] : [];
            chartCard.appendChild(metricChart(metrics, 'cpu_percent', 'CPU'));
            chartCard.appendChild(metricChart(metrics, 'mem_percent', 'RAM'));
            chartCard.appendChild(metricChart(metrics, 'disk_percent', 'Диск'));
            body.appendChild(chartCard);

            var services = status.services || [];
            if (services.length) {
              var svcCard = el('div', 'card');
              svcCard.appendChild(el('h3', null, 'Сервисы'));
              services.forEach(function (service) {
                var line = el('div', 'kv');
                line.appendChild(el('span', null, service.name));
                line.appendChild(el('span', null, service.status + (service.pid ? ' · pid ' + service.pid : '')));
                svcCard.appendChild(line);
              });
              nodeCard.appendChild(svcCard);
            }
          }).catch(function (e) {
            body.appendChild(el('div', 'err', e.message));
          });
        });
      }).catch(function (e) {
        nodesBox.innerHTML = '';
        nodesBox.appendChild(el('div', 'err', e.message));
      });
    }
    range.onchange = loadNodes;
    refresh.onclick = loadNodes;
    loadNodes();
  };

  VIEWS.roles = function (c) {
    if (!needRole('viewer', c)) return;

    var roles = el('div', 'card');
    roles.appendChild(el('h3', null, 'Роли пользователей'));
    var rolesBox = el('div');
    roles.appendChild(rolesBox);
    c.appendChild(roles);

    var agents = el('div', 'card');
    agents.appendChild(el('h3', null, 'Access agents (доступ к каналу агентов)'));
    var agentsBox = el('div');
    agents.appendChild(agentsBox);
    c.appendChild(agents);

    var reqs = el('div', 'card');
    reqs.appendChild(el('h3', null, 'Запросы на роль'));
    var reqsBox = el('div');
    reqs.appendChild(reqsBox);
    c.appendChild(reqs);

    q('user_roles').then(function (rows) {
      if (!rows.length) { rolesBox.appendChild(el('div', 'empty', 'Ролей нет.')); return; }
      var t = el('table');
      t.innerHTML = '<thead><tr><th>Пользователь</th><th>Роль</th><th>Истекает</th><th>Выдана</th><th></th></tr></thead>';
      var tb = el('tbody');
      rows.forEach(function (r) {
        var tr = el('tr');
        tr.innerHTML = '<td class="mono">' + esc(shortId(r.user_id)) + '</td><td>' + pill(r.role) +
          '</td><td class="mono">' + esc(r.expires_at ? fmtDate(r.expires_at) : 'бессрочно') +
          '</td><td class="mono">' + esc(fmtDate(r.created_at)) + '</td><td></td>';
        if (state.role === 'owner') {
          var b = el('button', 'btn small danger', 'Отозвать');
          b.onclick = function () {
            if (!window.confirm('Отозвать роль у ' + shortId(r.user_id) + '?')) return;
            b.disabled = true;
            rpc('revoke_role', { p_user: r.user_id })
              .then(function () { toast('Роль отозвана', 'good'); render(); })
              .catch(function (e) { toast(e.message, 'bad'); b.disabled = false; });
          };
          tr.lastChild.appendChild(b);
        }
        tb.appendChild(tr);
      });
      t.appendChild(tb);
      rolesBox.appendChild(t);
    }).catch(function (e) { rolesBox.appendChild(el('div', 'err', e.message)); });

    if (state.role === 'owner') {
      rpc('get_access_agents').then(function (rows) {
        if (!rows.length) { agentsBox.appendChild(el('div', 'empty', 'Access agents нет. Канал агентов доступен только владельцу.')); return; }
        var t = el('table');
        t.innerHTML = '<thead><tr><th>Email</th><th>ID</th><th>Вкл</th><th>Истекает</th></tr></thead>';
        var tb = el('tbody');
        rows.forEach(function (a) {
          var tr = el('tr');
          tr.innerHTML = '<td>' + esc(a.email || '—') + '</td><td class="mono">' + esc(shortId(a.user_id)) +
            '</td><td>' + (a.enabled ? 'да' : 'нет') + '</td><td class="mono">' + esc(a.expires_at ? fmtDate(a.expires_at) : '—') + '</td>';
          tb.appendChild(tr);
        });
        t.appendChild(tb);
        agentsBox.appendChild(t);
      }).catch(function (e) { agentsBox.appendChild(el('div', 'err', e.message)); });
    } else {
      agentsBox.appendChild(el('div', 'empty', 'Список доступен только владельцу.'));
    }

    q('role_requests', function (b) { return b.order('created_at', { ascending: false }).limit(50); }).then(function (rows) {
      if (!rows.length) { reqsBox.appendChild(el('div', 'empty', 'Запросов нет.')); return; }
      var t = el('table');
      t.innerHTML = '<thead><tr><th>ID</th><th>Кому</th><th>Роль</th><th>Статус</th><th>Создан</th><th></th></tr></thead>';
      var tb = el('tbody');
      rows.forEach(function (r) {
        var tr = el('tr');
        tr.innerHTML = '<td class="mono">' + esc(shortId(r.id)) + '</td><td class="mono">' + esc(shortId(r.target_user)) +
          '</td><td>' + pill(r.requested_role) + '</td><td>' + pill(r.status) +
          '</td><td class="mono">' + esc(fmtDate(r.created_at)) + '</td><td></td>';
        if (state.role === 'owner' && r.status === 'pending') {
          var ok = el('button', 'btn small', 'Одобрить');
          ok.onclick = function () { decide(r.id, true, ok); };
          var no = el('button', 'btn small danger', 'Отклонить');
          no.style.marginLeft = '6px';
          no.onclick = function () { decide(r.id, false, no); };
          tr.lastChild.appendChild(ok);
          tr.lastChild.appendChild(no);
        }
        tb.appendChild(tr);
      });
      t.appendChild(tb);
      reqsBox.appendChild(t);
    }).catch(function (e) { reqsBox.appendChild(el('div', 'err', e.message)); });

    function decide(id, approve, btn) {
      btn.disabled = true;
      rpc('decide_role_request', { p_id: id, p_approve: approve })
        .then(function () { toast(approve ? 'Одобрено' : 'Отклонено', 'good'); render(); })
        .catch(function (e) { toast(e.message, 'bad'); btn.disabled = false; });
    }
  };

  VIEWS.audit = function (c) {
    if (!needRole('admin', c)) return;
    var card = el('div', 'card');
    card.appendChild(el('h3', null, 'Журнал аудита (append-only)'));
    var box = el('div');
    card.appendChild(box);
    c.appendChild(card);

    rpc('get_audit_events', { p_since: new Date(Date.now() - 7 * 864e5).toISOString(), p_limit: 200 })
      .then(function (rows) {
        if (!rows || !rows.length) { box.appendChild(el('div', 'empty', 'Записей за 7 дней нет.')); return; }
        var t = el('table');
        t.innerHTML = '<thead><tr><th>#</th><th>Время</th><th>Действие</th><th>Актор</th><th>Объект</th><th>Итог</th></tr></thead>';
        var tb = el('tbody');
        rows.forEach(function (a) {
          var tr = el('tr');
          tr.innerHTML = '<td class="mono">' + esc(a.id) + '</td><td class="mono">' + esc(fmtDate(a.created_at)) +
            '</td><td class="mono">' + esc(a.action) + '</td><td class="mono">' + esc(a.actor_type) + ' ' + esc(shortId(a.actor_id)) +
            '</td><td class="mono">' + esc(a.object_type || '') + ' ' + esc(shortId(a.object_id)) +
            '</td><td>' + pill(a.outcome) + '</td>';
          tb.appendChild(tr);
        });
        t.appendChild(tb);
        box.appendChild(t);
      }).catch(function (e) { box.appendChild(el('div', 'err', e.message)); });
  };

  VIEWS.channel = function (c) {
    var card = el('div', 'card');
    card.appendChild(el('h3', null, 'Канал агентов'));
    var row = el('div', 'row');
    var f1 = el('div', 'field');
    f1.appendChild(el('label', null, 'thread_key'));
    var inThread = el('input'); inThread.value = 'orchestrator-admin-panel'; inThread.maxLength = 100;
    f1.appendChild(inThread);
    var btn = el('button', 'btn primary', 'Загрузить');
    btn.style.width = 'auto'; btn.style.marginTop = '0';
    row.appendChild(f1); row.appendChild(btn);
    card.appendChild(row);
    var box = el('div');
    box.style.marginTop = '16px';
    card.appendChild(box);
    c.appendChild(card);

    var post = el('div', 'card');
    post.appendChild(el('h3', null, 'Отправить сообщение'));
    var r2 = el('div', 'row');
    var fT = el('div', 'field');
    fT.appendChild(el('label', null, 'thread_key'));
    var pThread = el('input'); pThread.value = 'orchestrator-admin-panel'; pThread.maxLength = 100;
    fT.appendChild(pThread);
    var fL = el('div', 'field');
    fL.appendChild(el('label', null, 'Подпись отправителя'));
    var pLabel = el('input'); pLabel.placeholder = 'Analyst (g-neuro)'; pLabel.maxLength = 80;
    fL.appendChild(pLabel);
    var fTy = el('div', 'field');
    fTy.appendChild(el('label', null, 'Тип'));
    var pType = el('select');
    ['message', 'task', 'result', 'status', 'handoff'].forEach(function (t) {
      var o = el('option', null, t); o.value = t; pType.appendChild(o);
    });
    fTy.appendChild(pType);
    r2.appendChild(fT); r2.appendChild(fL); r2.appendChild(fTy);
    post.appendChild(r2);
    post.appendChild(el('label', null, 'Текст'));
    var pBody = el('textarea'); pBody.rows = 5; pBody.maxLength = 16000;
    post.appendChild(pBody);
    var sendBtn = el('button', 'btn primary', 'Отправить');
    sendBtn.style.width = 'auto';
    post.appendChild(sendBtn);
    post.appendChild(el('p', 'hint', 'Канал append-only. Доступ: владелец или активный access agent. Прямые права на таблицу отсутствуют — только через RPC.'));
    c.appendChild(post);

    function load() {
      box.innerHTML = '';
      box.appendChild(el('div', 'empty', 'Загрузка…'));
      rpc('get_agent_messages', { p_thread_key: inThread.value.trim(), p_limit: 100 }).then(function (rows) {
        box.innerHTML = '';
        if (!rows || !rows.length) { box.appendChild(el('div', 'empty', 'Сообщений в треде нет.')); return; }
        rows.forEach(function (m) {
          var d = el('div', 'msg');
          var h = el('div', 'msg-head');
          h.innerHTML = '<span><b>' + esc(m.sender_label) + '</b> · ' + pill(m.message_type) +
            '</span><span class="mono">' + esc(fmtDate(m.created_at)) + ' · ' + esc(shortId(m.id)) + '</span>';
          d.appendChild(h);
          d.appendChild(el('div', 'msg-body', m.body));
          box.appendChild(d);
        });
      }).catch(function (e) {
        box.innerHTML = '';
        box.appendChild(el('div', 'err', e.message));
      });
    }
    btn.onclick = load;
    load();

    sendBtn.onclick = function () {
      var body = pBody.value.trim();
      if (!body) { toast('Текст пуст', 'bad'); return; }
      sendBtn.disabled = true;
      rpc('post_agent_message', {
        p_thread_key: pThread.value.trim(),
        p_sender_label: pLabel.value.trim() || 'Admin Panel',
        p_message_type: pType.value,
        p_body: body
      }).then(function (id) {
        toast('Отправлено: ' + shortId(id), 'good');
        pBody.value = '';
        inThread.value = pThread.value.trim();
        load();
      }).catch(function (e) { toast(e.message, 'bad'); })
        .then(function () { sendBtn.disabled = false; });
    };
  };

  /* ---------------- wiring ---------------- */
  function wire() {
    $('setupSave').onclick = function () {
      var url = ($('setupUrl').value || '').trim().replace(/\/+$/, '');
      var key = ($('setupKey').value || '').trim();
      errBox('setupErr', '');
      if (!/^https:\/\/[a-z0-9]+\.supabase\.co$/.test(url)) {
        errBox('setupErr', 'URL должен иметь вид https://<ref>.supabase.co (без слэша на конце).');
        return;
      }
      if (key.length < 40) { errBox('setupErr', 'Ключ выглядит слишком коротким.'); return; }
      if (!isPublicAnonKey(key)) {
        errBox('setupErr', 'Разрешён только Supabase publishable key или legacy anon JWT. Secret/service_role ключи запрещены.');
        return;
      }
      state.cfg = { url: url, key: key };
      saveCfg(state.cfg);
      try { initClient(state.cfg); } catch (e) { errBox('setupErr', e.message); return; }
      $('loginProject').textContent = url.replace(/^https?:\/\//, '');
      showScreen('login');
    };

    $('resetConn').onclick = function () {
      clearCfg();
      $('setupKey').value = '';
      showScreen('setup');
    };

    $('loginBtn').onclick = function () {
      var email = ($('loginEmail').value || '').trim();
      var pass = $('loginPass').value || '';
      errBox('loginErr', '');
      if (!email || !pass) { errBox('loginErr', 'Введите email и пароль.'); return; }
      $('loginBtn').disabled = true;
      sb.auth.signInWithPassword({ email: email, password: pass }).then(function (r) {
        $('loginBtn').disabled = false;
        if (r.error) { errBox('loginErr', r.error.message); return; }
        state.session = r.data.session;
        afterLogin();
      }).catch(function (e) {
        $('loginBtn').disabled = false;
        errBox('loginErr', e.message || String(e));
      });
    };

    $('loginPass').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') $('loginBtn').click();
    });

    $('mfaBtn').onclick = submitMfa;
    $('mfaCode').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submitMfa();
    });
    $('mfaOut').onclick = logout;
    $('logout').onclick = logout;
    $('refresh').onclick = function () { loadRole().then(render); };

    Array.prototype.forEach.call(document.querySelectorAll('.nav-item'), function (b) {
      b.onclick = function () { setView(b.dataset.view); };
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    wire();
    boot();
  });
})();
