// ffos · Tshark 抓包控制台前端脚本。
// 对接同源相对路径 API（api/...），经 ffos 网关 /apps/com.ffos.tshark/ 子路径访问。
// 所有颜色来自 styles.css 的 CSS 变量；明暗主题跟随系统/宿主（data-theme）。
(function () {
  'use strict';

  // ===== 状态 =====
  var state = {
    sessions: [],        // 会话摘要列表（来自 GET api/captures）
    activeId: null,      // 当前选中会话
    runningId: null,     // 正在抓包的会话
    packets: [],         // 当前会话包列表（服务端返回的分页数据）
    packetTotal: 0,
    parsedThrough: 0,
    displayFilter: '',
    activeTab: 'conv',
    selectedNo: null,
    pollTimer: null,
    eventSource: null,
    runtimeOk: false,
    fieldsWarned: false,  // 运行时不可用时只提示一次，避免每次输入都打扰
    hintTimer: null,      // 字段提示防抖定时器
    hintSeq: 0,           // 提示请求序号，丢弃过期的异步响应
    lastTitle: ''         // 最近一次通过 Host Bridge 下发的窗口标题（去重用）
  };

  function $(id) { return document.getElementById(id); }
  var el = {};

  // ===== 工具 =====
  function escapeHtml(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function protoClass(p) {
    var k = String(p || '').toLowerCase();
    if (k.indexOf('tls') === 0) return 'tls';
    if (k.indexOf('http') === 0) return 'http';
    if (k.indexOf('dns') === 0) return 'dns';
    if (k.indexOf('icmp') === 0) return 'icmp';
    if (k.indexOf('arp') === 0) return 'arp';
    if (k.indexOf('tcp') === 0) return 'tcp';
    if (k.indexOf('udp') === 0) return 'udp';
    return 'tcp';
  }
  function fmtTime(t) {
    // tshark -T fields 的相对时间（秒）；显示为 mm:ss.ssssss
    var v = Number(t);
    if (isNaN(v)) return String(t || '');
    var m = Math.floor(v / 60);
    var s = v - m * 60;
    return (m < 10 ? '0' + m : m) + ':' + (s < 10 ? '0' : '') + s.toFixed(6);
  }
  function activeSession() {
    for (var i = 0; i < state.sessions.length; i++) {
      if (state.sessions[i].id === state.activeId) return state.sessions[i];
    }
    return null;
  }

  // ===== Host Bridge（ffos 桌面宿主） =====
  // ffos 桌面 iframe 应用通过 postMessage 与宿主通信：消息必须是对象，必带协议版本 v:1 与 type，
  // 建议携带 manifest id（appId）便于多窗口定位；未知消息宿主会忽略。应用可独立加载，不依赖宿主。
  // 参见 ffos/docs/app-dev/guide.md §4 与 web/src/wm/protocol.ts。
  var HOST_APP_ID = 'com.ffos.tshark';
  function hostBridgeSend(type, payload) {
    // 独立加载（非 iframe，window.parent === window）时不发送，避免向自身 postMessage。
    if (!window.parent || window.parent === window) return;
    var msg = { type: type, v: 1, appId: HOST_APP_ID };
    if (payload) {
      Object.keys(payload).forEach(function (k) { msg[k] = payload[k]; });
    }
    try {
      // 宿主与 iframe 同源；用 '*' 满足指南示例（宿主侧会按 event.source 校验来源）。
      window.parent.postMessage(msg, '*');
    } catch (e) { /* 宿主不可用时静默忽略，不影响应用独立运行 */ }
  }

  // ===== API（相对路径） =====
  // apiFetch 统一请求：返回 {ok, status, data}；网络错误与业务错误都转为 error 对象。
  function apiFetch(path, options) {
    options = options || {};
    var init = { method: options.method || 'GET', headers: options.headers || {} };
    if (options.body !== undefined) {
      if (typeof options.body === 'string') {
        init.body = options.body;
        if (!init.headers['Content-Type']) init.headers['Content-Type'] = 'application/json';
      } else {
        init.body = options.body;
      }
    }
    return fetch(path, init).then(function (resp) {
      var ct = resp.headers.get('Content-Type') || '';
      if (ct.indexOf('application/json') !== -1) {
        return resp.json().then(function (data) {
          return { ok: resp.ok, status: resp.status, data: data };
        });
      }
      return { ok: resp.ok, status: resp.status, data: null };
    }).catch(function (err) {
      return { ok: false, status: 0, data: { error: { code: 'NETWORK', message: String(err) } } };
    });
  }
  function errMessage(res) {
    if (res && res.data && res.data.error) return res.data.error.message || res.data.error.code;
    return '请求失败';
  }
  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.hidden = false;
    if (showToast._t) clearTimeout(showToast._t);
    showToast._t = setTimeout(function () { el.toast.hidden = true; }, 4200);
  }

  // ===== 接口列表（GET api/interfaces） =====
  var interfacesCache = [];
  function loadInterfaces() {
    return apiFetch('api/interfaces').then(function (res) {
      if (!res.ok) {
        interfacesCache = [];
        el.ifaceHint.textContent = '读取接口失败：' + errMessage(res);
        return;
      }
      interfacesCache = (res.data && res.data.interfaces) || [];
      renderInterfaces();
    });
  }
  function renderInterfaces() {
    var q = el.ifaceFilter.value.trim().toLowerCase();
    var prev = el.ifaceSelect.value;
    var list = interfacesCache.filter(function (i) {
      return !q || i.name.toLowerCase().indexOf(q) !== -1 || (i.desc || '').toLowerCase().indexOf(q) !== -1;
    });
    el.ifaceSelect.innerHTML = '';
    if (list.length === 0) {
      var o = document.createElement('option');
      o.value = ''; o.textContent = '没有匹配的接口';
      el.ifaceSelect.appendChild(o);
      el.ifaceHint.textContent = interfacesCache.length ? '换个关键词试试' : '未读到接口（dumpcap -D）';
      return;
    }
    list.forEach(function (i) {
      var o = document.createElement('option');
      o.value = i.name;
      o.textContent = i.name + (i.desc ? ' — ' + i.desc : '');
      el.ifaceSelect.appendChild(o);
    });
    if (list.some(function (i) { return i.name === prev; })) el.ifaceSelect.value = prev;
    el.ifaceHint.textContent = 'dumpcap -D 读取本机接口 · 匹配 ' + list.length + ' 个';
  }

  // ===== 会话列表与状态 =====
  function loadCaptures() {
    return apiFetch('api/captures').then(function (res) {
      if (!res.ok) return;
      // 记录刷新前仍在抓包的会话，刷新后转为 stopped/failed 时通过 Host Bridge 发桌面通知。
      var wasRunning = {};
      state.sessions.forEach(function (sess) { if (sess.state === 'running') wasRunning[sess.id] = true; });
      state.sessions = (res.data && res.data.captures) || [];
      state.sessions.forEach(function (sess) {
        if (wasRunning[sess.id] && sess.state !== 'running') {
          hostBridgeSend('ffos:notify', {
            text: sess.state === 'failed'
              ? ('抓包失败：' + sess.id)
              : ('抓包已结束：' + sess.id + '（' + sess.packets + ' 包）')
          });
        }
      });
      // 当前会话若已不存在则回退到最后一个。
      if (!state.sessions.some(function (s) { return s.id === state.activeId; })) {
        state.activeId = state.sessions.length ? state.sessions[state.sessions.length - 1].id : null;
        state.packets = [];
        state.selectedNo = null;
      }
      // 运行中的会话记录。
      state.runningId = null;
      state.sessions.forEach(function (s) {
        if (s.state === 'running') state.runningId = s.id;
      });
      renderStatus();
      renderPackets();
    });
  }
  function renderStatus() {
    var s = activeSession();
    var running = !!(s && s.state === 'running');
    el.statePill.className = 'pill ' + (running ? 'running' : (s && s.state === 'failed' ? 'dropped' : 'stopped'));
    el.stateText.textContent = running ? '抓包中' : (s ? (s.state === 'failed' ? '失败' : '已停止') : '未抓包');
    // 通过 Host Bridge 更新窗口标题（变化时才发，避免轮询重复 postMessage）。
    var title = 'Tshark 抓包分析' + (running ? ' · 抓包中' : (s ? (s.state === 'failed' ? ' · 失败' : ' · 已停止') : ''));
    if (title !== state.lastTitle) {
      state.lastTitle = title;
      hostBridgeSend('ffos:window.setTitle', { title: title });
    }
    el.startBtn.disabled = !!state.runningId;
    el.stopBtn.disabled = !state.runningId;
    el.recvCount.textContent = s ? String(s.received) : '0';
    var dropped = s ? s.dropped : 0;
    el.dropPill.hidden = dropped <= 0;
    el.dropCount.textContent = String(dropped);
    el.lossBanner.hidden = dropped <= 0;
    el.lossDropped.textContent = String(dropped);
    el.lossReceived.textContent = s ? String(s.received) : '0';
    el.exportBtn.disabled = !s || !s.packets;
    el.deleteBtn.disabled = !s;
    // 环形覆盖提示：后端在 summary 下发 ringOverwritten（序号最小>1 或最大>ringFiles）。
    var ringOver = !!(s && s.ringOverwritten);
    el.ringBanner.hidden = !ringOver;
    if (ringOver) el.ringFileCount.textContent = String(s.files || 0);
    // 缓冲提示联动。
    var b = Number(el.bufferMiB.value) || 0;
    if (b > 0 && b <= 2) {
      el.bufferNote.className = 'note warn';
      el.bufferNote.textContent = '当前缓冲 ' + b + ' MiB 偏小（默认仅 2 MiB），高速流量下容易丢包；建议至少 16 MiB。';
    } else {
      el.bufferNote.className = 'note';
      el.bufferNote.textContent = '当前采集缓冲 ' + b + ' MiB；丢包数在抓包结束时按 dumpcap 汇总行统计（Received / Dropped）。';
    }
    // 会话下拉。
    el.sessionSelect.innerHTML = '';
    state.sessions.forEach(function (sess) {
      var o = document.createElement('option');
      o.value = sess.id;
      var st = sess.state === 'running' ? '抓包中' : (sess.state === 'failed' ? '失败' : '已停止');
      var hist = sess.history ? '历史' : '';
      o.textContent = sess.id + ' · ' + (hist ? hist + ' · ' : '') + sess.title + ' · ' + sess.packets + ' 包 · ' + st;
      el.sessionSelect.appendChild(o);
    });
    if (state.activeId) el.sessionSelect.value = state.activeId;
  }

  // ===== 包列表 =====
  function renderPackets() {
    var rows = state.packets;
    el.packetBody.innerHTML = '';
    rows.forEach(function (p) {
      var tr = document.createElement('tr');
      tr.dataset.no = String(p.number);
      if (state.selectedNo === p.number) tr.className = 'selected';
      tr.innerHTML =
        '<td class="num muted">' + p.number + '</td>' +
        '<td>' + escapeHtml(fmtTime(p.time)) + '</td>' +
        '<td>' + escapeHtml(p.source) + '</td>' +
        '<td>' + escapeHtml(p.dest) + '</td>' +
        '<td><span class="chip ' + protoClass(p.protocol) + '">' + escapeHtml(p.protocol) + '</span></td>' +
        '<td class="num">' + p.length + '</td>' +
        '<td class="info-cell">' + escapeHtml(p.info) + '</td>';
      tr.addEventListener('click', function () { selectPacket(p.number); });
      el.packetBody.appendChild(tr);
    });
    el.packetEmpty.hidden = rows.length !== 0;
    el.packetCounts.textContent = '共 ' + state.packetTotal + ' 包 · 显示 ' + rows.length + ' 包' +
      (state.displayFilter ? ' · 过滤：' + state.displayFilter : '');
    el.parsedTag.textContent = '已解析至第 ' + state.parsedThrough + ' 包';
  }
  function loadPackets() {
    var s = activeSession();
    if (!s) {
      state.packets = []; state.packetTotal = 0; state.parsedThrough = 0;
      renderPackets();
      return Promise.resolve();
    }
    var path = 'api/captures/' + encodeURIComponent(s.id) + '/packets?limit=400&filter=' +
      encodeURIComponent(state.displayFilter);
    return apiFetch(path).then(function (res) {
      if (!res.ok) {
        if (res.data && res.data.error && res.data.error.code === 'INVALID_FILTER') {
          showToast('显示过滤器非法：' + state.displayFilter);
        }
        return;
      }
      state.packets = res.data.packets || [];
      state.packetTotal = res.data.total || 0;
      state.parsedThrough = res.data.parsedThroughPacket || 0;
      renderPackets();
    });
  }

  // ===== 包详情（协议树 + 十六进制） =====
  function selectPacket(no) {
    var s = activeSession();
    if (!s) return;
    state.selectedNo = no;
    renderPackets();
    apiFetch('api/captures/' + encodeURIComponent(s.id) + '/packets/' + no + '/detail').then(function (res) {
      if (!res.ok) { showToast('读取包详情失败：' + errMessage(res)); return; }
      renderDetail(res.data);
    });
  }
  function renderDetail(d) {
    var p = null;
    for (var i = 0; i < state.packets.length; i++) {
      if (state.packets[i].number === d.number) { p = state.packets[i]; break; }
    }
    el.detailTitle.innerHTML = '<h2>包详情</h2><span class="packet-no">#' + d.number + '</span>' +
      (p ? '<span class="chip ' + protoClass(p.protocol) + '">' + escapeHtml(p.protocol) + '</span>' +
        '<span>' + escapeHtml(p.source) + ' → ' + escapeHtml(p.dest) + '</span>' : '');
    el.hexTitle.innerHTML = '<h2>字节</h2><span class="packet-no">#' + d.number + '</span>' +
      (p ? '<span>' + p.length + ' bytes</span>' : '');
    // 协议树：按缩进层级渲染可折叠树。
    var tree = document.createElement('div');
    tree.className = 'tree';
    var lines = String(d.tree || '').split('\n');
    var lastLayer = null;
    lines.forEach(function (line) {
      if (line.trim() === '') return;
      var indent = line.match(/^(\s*)/)[1].length;
      var isLayer = indent === 0;
      var row = document.createElement('div');
      row.className = 'tree-line ' + (isLayer ? 'layer' : 'child');
      if (isLayer) {
        var caret = document.createElement('span');
        caret.className = 'caret';
        caret.textContent = '▾';
        row.appendChild(caret);
      }
      var text = document.createElement('span');
      text.textContent = line.trim();
      row.appendChild(text);
      if (isLayer) {
        lastLayer = row;
        row.addEventListener('click', function () {
          row.classList.toggle('collapsed');
          row.querySelector('.caret').textContent = row.classList.contains('collapsed') ? '▸' : '▾';
          // 折叠其后的子行。
          var n = row.nextElementSibling;
          while (n && n.classList.contains('child')) {
            n.style.display = row.classList.contains('collapsed') ? 'none' : '';
            n = n.nextElementSibling;
          }
        });
      } else {
        row.style.paddingLeft = Math.max(22, indent * 8) + 'px';
      }
      tree.appendChild(row);
    });
    el.detailBody.innerHTML = '';
    el.detailBody.appendChild(tree);
    // 十六进制。
    var hex = document.createElement('div');
    hex.className = 'hex';
    hex.textContent = d.hex || '（无字节输出）';
    el.hexBody.innerHTML = '';
    el.hexBody.appendChild(hex);
  }

  // ===== 统计弹窗 =====
  function openStats() {
    renderStats();
    el.statsOverlay.hidden = false;
  }
  function renderStats() {
    var s = activeSession();
    var body = el.statsPanel;
    body.innerHTML = '';
    if (!s) {
      body.innerHTML = '<div class="empty-row">请先选择一个会话。</div>';
      return;
    }
    var path = 'api/captures/' + encodeURIComponent(s.id) + '/stats?type=' +
      encodeURIComponent(state.activeTab) + '&filter=' + encodeURIComponent(state.displayFilter);
    body.innerHTML = '<div class="empty-row">统计计算中…</div>';
    apiFetch(path).then(function (res) {
      if (!res.ok) {
        body.innerHTML = '<div class="empty-row">' + escapeHtml(errMessage(res)) + '</div>';
        return;
      }
      var pre = document.createElement('pre');
      pre.textContent = (res.data && res.data.text) || '（无统计数据）';
      body.innerHTML = '';
      body.appendChild(pre);
    });
  }

  // ===== 抓包设置与开始抓包 =====
  function openSettings() {
    if (state.runningId) return;
    el.settingsOverlay.hidden = false;
    loadInterfaces().then(function () { el.ifaceSelect.focus(); });
  }
  function closeSettings() { el.settingsOverlay.hidden = true; }
  function startCaptureFromSettings() {
    var iface = el.ifaceSelect.value;
    if (!iface) { showToast('请先选择抓包接口。'); return; }
    var cfg = {
      interface: iface,
      filter: el.captureFilter.value.trim(),
      snaplen: Math.max(0, Number(el.snaplen.value) || 0),
      promisc: !!el.promisc.checked,
      bufferMiB: Math.max(1, Number(el.bufferMiB.value) || 16),
      ringFilesizeMB: Math.max(1, Number(el.ringSize.value) || 64),
      ringFiles: Math.max(1, Number(el.ringFiles.value) || 4),
      duration: Math.max(0, Number(el.autoStop.value) || 0),
      maxPackets: Math.max(0, Number(el.maxPackets.value) || 0)
    };
    el.settingsStart.disabled = true;
    apiFetch('api/captures', { method: 'POST', body: JSON.stringify(cfg) }).then(function (res) {
      el.settingsStart.disabled = false;
      if (!res.ok) {
        showToast('开始抓包失败：' + errMessage(res));
        return;
      }
      closeSettings();
      state.activeId = res.data.captureId;
      state.runningId = res.data.captureId;
      state.selectedNo = null;
      state.packets = [];
      state.packetTotal = 0;
      state.parsedThrough = 0;
      el.detailTitle.innerHTML = '<h2>包详情</h2><span class="muted">未选择数据包</span>';
      el.detailBody.innerHTML = '<div class="detail-empty">抓包进行中，点击列表中的包查看协议层级与字节。</div>';
      el.hexTitle.innerHTML = '<h2>字节</h2><span class="muted">未选择数据包</span>';
      el.hexBody.innerHTML = '<div class="detail-empty">这里显示包字节（对应 tshark -x）。</div>';
      showToast('已开始抓包：' + iface + (cfg.filter ? '（捕获过滤：' + cfg.filter + '）' : '') + ' · 缓冲 ' + cfg.bufferMiB + ' MiB');
      loadCaptures().then(function () {
        loadPackets();
        startPolling();
      });
    });
  }
  function stopCapture() {
    var id = state.runningId || state.activeId;
    if (!id) return;
    apiFetch('api/captures/' + encodeURIComponent(id) + '/stop', { method: 'POST' }).then(function (res) {
      if (!res.ok) { showToast('停止失败：' + errMessage(res)); return; }
      showToast('抓包已停止，数据已保留，可导出或继续查看。');
      stopPolling();
      loadCaptures().then(function () { loadPackets(); });
    });
  }

  // ===== 实时刷新（轮询包列表与状态，700ms） =====
  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(function () {
      if (!state.activeId) return;
      loadCaptures();
      loadPackets();
    }, 700);
  }
  function stopPolling() {
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
  }

  // ===== 字段/协议提示（GET api/fields?q=，来自 tshark -G fields/protocols 缓存） =====
  // scheduleFieldHints 在显示过滤器聚焦/输入时防抖请求服务端字段/协议索引（带 q 关键词），
  // 用 hintSeq 丢弃过期响应；运行时不可用时接口返回 200 + warning，此时隐藏提示条并轻提示一次。
  function scheduleFieldHints() {
    if (state.hintTimer) clearTimeout(state.hintTimer);
    state.hintTimer = setTimeout(loadFieldHints, 150);
  }
  function loadFieldHints() {
    var q = el.displayFilter.value.trim();
    // 空输入时取前 1000 项填充 datalist；有输入时按 q 精确查询前 50 项。
    var path = 'api/fields?limit=' + (q ? '50' : '1000') + (q ? '&q=' + encodeURIComponent(q) : '');
    var seq = ++state.hintSeq;
    apiFetch(path).then(function (res) {
      if (seq !== state.hintSeq) return; // 丢弃过期响应
      if (!res.ok || !res.data) { el.filterHints.hidden = true; return; }
      if (res.data.warning) {
        // 运行时不可用（200 + warning）：安静降级，只轻提示一次。
        el.filterHints.hidden = true;
        if (!state.fieldsWarned) {
          state.fieldsWarned = true;
          showToast('字段提示暂不可用：' + res.data.warning);
        }
        return;
      }
      var fields = res.data.fields || [];
      var protos = res.data.protocols || [];
      // 协议名在前、字段名在后，去重后写入 datalist（仅空输入时全量填充）与提示条。
      var seen = {};
      var candidates = [];
      protos.concat(fields).forEach(function (v) {
        if (typeof v === 'string' && v && !seen[v]) { seen[v] = true; candidates.push(v); }
      });
      if (!q) {
        var dl = el.fieldSuggestions;
        if (dl) {
          dl.innerHTML = '';
          candidates.forEach(function (v) {
            var o = document.createElement('option');
            o.value = v;
            dl.appendChild(o);
          });
        }
        el.filterHints.hidden = true;
        return;
      }
      if (!candidates.length) { el.filterHints.hidden = true; return; }
      el.filterHints.innerHTML = '';
      var label = document.createElement('span');
      label.className = 'hint-label';
      label.textContent = '字段/协议提示：';
      el.filterHints.appendChild(label);
      // 提示条最多展示 12 项，避免占满过滤条。
      candidates.slice(0, 12).forEach(function (v) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'chip-btn';
        b.textContent = v;
        b.addEventListener('click', function () {
          el.displayFilter.value = v;
          applyFilter();
          el.filterHints.hidden = true;
        });
        el.filterHints.appendChild(b);
      });
      el.filterHints.hidden = false;
    });
  }

  // ===== 显示过滤 =====
  function applyFilter() {
    state.displayFilter = el.displayFilter.value.trim();
    loadPackets();
  }
  function clearFilter() {
    el.displayFilter.value = '';
    state.displayFilter = '';
    loadPackets();
  }

  // ===== 删除会话（当前会话或重启后扫描到的历史会话） =====
  // 宿主 sandbox 禁用 alert/confirm/prompt，删除前用应用内弹窗确认。
  function fmtBytes(n) {
    var v = Number(n) || 0;
    if (v >= 1024 * 1024 * 1024) return (v / 1024 / 1024 / 1024).toFixed(2) + ' GB';
    if (v >= 1024 * 1024) return (v / 1024 / 1024).toFixed(1) + ' MB';
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
    return v + ' B';
  }
  function openDelete() {
    var s = activeSession();
    if (!s) { showToast('请先选择一个会话。'); return; }
    el.deleteSession.textContent = s.id + '（' + (s.history ? '历史会话' : (s.title || s.interface)) + '，' + s.packets + ' 包）';
    el.deleteSize.textContent = fmtBytes(s.sizeBytes);
    el.deleteNote.hidden = s.state !== 'running';
    el.deleteOverlay.hidden = false;
    el.deleteConfirm.focus();
  }
  function confirmDelete() {
    var s = activeSession();
    if (!s) { el.deleteOverlay.hidden = true; return; }
    el.deleteConfirm.disabled = true;
    apiFetch('api/captures/' + encodeURIComponent(s.id), { method: 'DELETE' }).then(function (res) {
      el.deleteConfirm.disabled = false;
      el.deleteOverlay.hidden = true;
      if (!res.ok) { showToast('删除失败：' + errMessage(res)); return; }
      showToast('已删除：' + s.id + '（' + fmtBytes(s.sizeBytes) + '）');
      // 删除的是运行中的会话时停止轮询（其 dumpcap 已由后端停止）。
      if (state.runningId === s.id) { stopPolling(); state.runningId = null; }
      // 清掉当前选中与详情，等待列表刷新后回退到最后一个会话或空。
      state.selectedNo = null;
      state.packets = []; state.packetTotal = 0; state.parsedThrough = 0;
      el.detailTitle.innerHTML = '<h2>包详情</h2><span class="muted">未选择数据包</span>';
      el.detailBody.innerHTML = '<div class="detail-empty">在包列表点击任一数据包，这里显示协议层级（对应 tshark -V）。</div>';
      el.hexTitle.innerHTML = '<h2>字节</h2><span class="muted">未选择数据包</span>';
      el.hexBody.innerHTML = '<div class="detail-empty">这里显示包字节（对应 tshark -x）。</div>';
      if (state.activeId === s.id) state.activeId = null;
      return loadCaptures().then(function () { loadPackets(); });
    });
  }

  // ===== 导出 =====
  function openExport() {
    var s = activeSession();
    if (!s) { showToast('请先选择一个会话。'); return; }
    el.exportSession.textContent = s.id + '（' + s.packets + ' 包）';
    el.exportFilterText.textContent = state.displayFilter || '无（导出全部）';
    el.exportOverlay.hidden = false;
    el.exportFormat.focus();
  }
  function confirmExport() {
    var s = activeSession();
    if (!s) return;
    var fmt = el.exportFormat.value;
    var useFilter = el.exportFiltered.checked && state.displayFilter;
    var url = 'api/captures/' + encodeURIComponent(s.id) + '/export?format=' + encodeURIComponent(fmt) +
      (useFilter ? '&filter=' + encodeURIComponent(state.displayFilter) : '');
    el.exportOverlay.hidden = true;
    // 通过隐藏 a 触发浏览器下载（网关会话由同源 cookie 携带）。
    var a = document.createElement('a');
    a.href = url;
    a.download = '';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    showToast('已请求导出：' + s.id + '.' + fmt + (useFilter ? '（显示过滤：' + state.displayFilter + '）' : ''));
  }

  // ===== 打开已有抓包文件（上传 -> 离线会话） =====
  function openFilePick() { el.fileInput.click(); }
  function uploadFile() {
    var f = el.fileInput.files && el.fileInput.files[0];
    if (!f) return;
    var fd = new FormData();
    fd.append('file', f);
    showToast('正在上传并解析 ' + f.name + ' …');
    apiFetch('api/import', { method: 'POST', body: fd }).then(function (res) {
      el.fileInput.value = '';
      if (!res.ok) { showToast('打开文件失败：' + errMessage(res)); return; }
      state.activeId = res.data.captureId;
      state.selectedNo = null;
      showToast('已打开：' + f.name + '（' + res.data.capture.packets + ' 包）');
      loadCaptures().then(function () {
        loadPackets();
        stopPolling();
      });
    });
  }

  // ===== 事件绑定 =====
  function bindEvents() {
    el.ifaceFilter.addEventListener('input', renderInterfaces);
    el.bufferMiB.addEventListener('input', renderStatus);
    el.startBtn.addEventListener('click', openSettings);
    el.settingsCancel.addEventListener('click', closeSettings);
    el.settingsStart.addEventListener('click', startCaptureFromSettings);
    el.settingsOverlay.addEventListener('click', function (e) { if (e.target === el.settingsOverlay) closeSettings(); });
    el.stopBtn.addEventListener('click', stopCapture);
    el.sessionSelect.addEventListener('change', function () {
      state.activeId = el.sessionSelect.value;
      state.selectedNo = null;
      state.packets = []; state.packetTotal = 0; state.parsedThrough = 0;
      el.detailTitle.innerHTML = '<h2>包详情</h2><span class="muted">未选择数据包</span>';
      el.detailBody.innerHTML = '<div class="detail-empty">在包列表点击任一数据包，这里显示协议层级（对应 tshark -V）。</div>';
      el.hexTitle.innerHTML = '<h2>字节</h2><span class="muted">未选择数据包</span>';
      el.hexBody.innerHTML = '<div class="detail-empty">这里显示包字节（对应 tshark -x）。</div>';
      renderStatus();
      renderPackets();
      loadPackets();
    });
    el.displayFilter.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') applyFilter();
    });
    // 过滤输入聚焦/输入时加载字段提示并刷新匹配项；失焦后隐藏提示条。
    el.displayFilter.addEventListener('focus', scheduleFieldHints);
    el.displayFilter.addEventListener('input', scheduleFieldHints);
    el.displayFilter.addEventListener('blur', function () {
      // 延迟隐藏，允许点击提示条中的字段按钮（button 点击发生在 blur 之后）。
      setTimeout(function () { el.filterHints.hidden = true; }, 150);
    });
    el.applyFilterBtn.addEventListener('click', applyFilter);
    el.clearFilterBtn.addEventListener('click', clearFilter);
    el.filterChips.addEventListener('click', function (e) {
      var btn = e.target.closest('.chip-btn');
      if (!btn) return;
      el.displayFilter.value = btn.dataset.filter;
      applyFilter();
    });
    el.statsBtn.addEventListener('click', openStats);
    el.statsClose.addEventListener('click', function () { el.statsOverlay.hidden = true; });
    el.statsOverlay.addEventListener('click', function (e) { if (e.target === el.statsOverlay) el.statsOverlay.hidden = true; });
    el.exportBtn.addEventListener('click', openExport);
    el.exportCancel.addEventListener('click', function () { el.exportOverlay.hidden = true; });
    el.exportConfirm.addEventListener('click', confirmExport);
    el.exportOverlay.addEventListener('click', function (e) { if (e.target === el.exportOverlay) el.exportOverlay.hidden = true; });
    el.deleteBtn.addEventListener('click', openDelete);
    el.deleteCancel.addEventListener('click', function () { el.deleteOverlay.hidden = true; });
    el.deleteConfirm.addEventListener('click', confirmDelete);
    el.deleteOverlay.addEventListener('click', function (e) { if (e.target === el.deleteOverlay) el.deleteOverlay.hidden = true; });
    el.openFileBtn.addEventListener('click', openFilePick);
    el.fileInput.addEventListener('change', uploadFile);
    document.querySelectorAll('.tab').forEach(function (tab) {
      tab.addEventListener('click', function () {
        state.activeTab = tab.dataset.tab;
        document.querySelectorAll('.tab').forEach(function (t) {
          t.setAttribute('aria-selected', t === tab ? 'true' : 'false');
        });
        renderStats();
      });
    });
  }

  // ===== 启动 =====
  function init() {
    el = {
      statePill: $('statePill'), stateText: $('stateText'),
      recvPill: $('recvPill'), recvCount: $('recvCount'),
      dropPill: $('dropPill'), dropCount: $('dropCount'),
      startBtn: $('startBtn'), stopBtn: $('stopBtn'), statsBtn: $('statsBtn'),
      exportBtn: $('exportBtn'), deleteBtn: $('deleteBtn'), openFileBtn: $('openFileBtn'),
      sessionSelect: $('sessionSelect'),
      displayFilter: $('displayFilter'), fieldSuggestions: $('fieldSuggestions'), filterHints: $('filterHints'),
      applyFilterBtn: $('applyFilterBtn'), clearFilterBtn: $('clearFilterBtn'),
      filterChips: $('filterChips'),
      lossBanner: $('lossBanner'), lossDropped: $('lossDropped'), lossReceived: $('lossReceived'),
      ringBanner: $('ringBanner'), ringFileCount: $('ringFileCount'),
      packetCounts: $('packetCounts'), parsedTag: $('parsedTag'),
      packetBody: $('packetBody'), packetEmpty: $('packetEmpty'),
      detailTitle: $('detailTitle'), detailBody: $('detailBody'),
      hexTitle: $('hexTitle'), hexBody: $('hexBody'),
      settingsOverlay: $('settingsOverlay'), settingsCancel: $('settingsCancel'), settingsStart: $('settingsStart'),
      ifaceFilter: $('ifaceFilter'), ifaceSelect: $('ifaceSelect'), ifaceHint: $('ifaceHint'),
      captureFilter: $('captureFilter'), snaplen: $('snaplen'), autoStop: $('autoStop'), maxPackets: $('maxPackets'),
      promisc: $('promisc'), bufferMiB: $('bufferMiB'), ringSize: $('ringSize'), ringFiles: $('ringFiles'),
      bufferNote: $('bufferNote'),
      statsOverlay: $('statsOverlay'), statsClose: $('statsClose'), statsPanel: $('statsPanel'),
      exportOverlay: $('exportOverlay'), exportSession: $('exportSession'), exportFormat: $('exportFormat'),
      exportFiltered: $('exportFiltered'), exportFilterText: $('exportFilterText'),
      exportCancel: $('exportCancel'), exportConfirm: $('exportConfirm'),
      deleteOverlay: $('deleteOverlay'), deleteSession: $('deleteSession'), deleteSize: $('deleteSize'),
      deleteNote: $('deleteNote'), deleteCancel: $('deleteCancel'), deleteConfirm: $('deleteConfirm'),
      fileInput: $('fileInput'),
      toast: $('toast')
    };
    bindEvents();
    // 读取运行时健康状态。
    apiFetch('api/health').then(function (res) {
      var ok = res.ok && res.data && res.data.tsharkAvailable;
      state.runtimeOk = !!ok;
      if (!ok) showToast('tshark 运行时不可用：抓包、分析与导出将不可用（检查随包 bin/tshark）');
    });
    loadCaptures().then(function () {
      renderStatus();
      loadPackets();
    });
    renderInterfaces();
    renderStatus();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
