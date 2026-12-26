/* fp.js — клиентский зонд телеметрии MirrorWAF.
 *
 * Собирает в браузере:
 *  - базовые сигналы навигатора (UA, платформа, язык, таймзона, экран);
 *  - Canvas-отпечаток ДВАЖДЫ (детект нестабильного шума);
 *  - AudioContext-отпечаток ДВАЖДЫ (то же);
 *  - WebGL vendor/renderer, хэш отрендеренного изображения и параметров;
 *  - ClientRects (субпиксельные координаты) и детект системных шрифтов;
 *  - enumerateDevices и SpeechSynthesis.getVoices();
 *  - WebRTC ICE-кандидаты (host/srflx/relay) через публичные STUN-серверы.
 *
 * Всё отправляется строго по контракту BrowserTelemetry на POST /api/telemetry.
 * Ответ сервера (вердикты) отдаётся в Promise -> отрисовывает дашборд index.html.
 */

'use strict';

const STUN_SERVERS = [
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
  'stun:stun.cloudflare.com:3478',
];

const FONT_PROBE_LIST = [
  // windows / macos / linux / android — маркеры платформ
  'Segoe UI', 'Calibri', 'Cambria', 'Consolas', 'Comic Sans MS', 'Candara',
  'Helvetica Neue', 'Menlo', 'Geneva', 'Lucida Grande', 'Monaco',
  'Ubuntu', 'Cantarell', 'DejaVu Sans', 'Liberation Sans', 'FreeSerif', 'Noto Sans CJK SC',
  'Roboto', 'Noto Sans',
  // нейтральные, есть почти везде
  'Arial', 'Courier New', 'Georgia', 'Times New Roman', 'Verdana',
];

const FONT_TEST_STRING = 'mmmmmmmmmmlli WWWW@#%';

function fnv1a(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return ('00000000' + h.toString(16)).slice(-8) + ('00000000' + ((h * 2654435761) >>> 0).toString(16)).slice(-8);
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(text) {
  if (!crypto || !crypto.subtle) return fnv1a(text);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return toHex(digest.buffer).slice(0, 64);
}

function sha256HexSync(text) {
  return fnv1a(text);
}

function safe(fn, fallback) {
  try {
    const value = fn();
    return value === undefined ? fallback : value;
  } catch (err) {
    return fallback;
  }
}

async function safeAsync(fn, fallback) {
  try {
    return await fn();
  } catch (err) {
    return fallback;
  }
}

function canvasFingerprintOnce() {
  return safe(() => {
    const canvas = document.createElement('canvas');
    canvas.width = 280;
    canvas.height = 64;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = '#f2f';
    ctx.fillRect(100, 8, 90, 22);
    ctx.fillStyle = '#0f0';
    ctx.font = '17px "Arial 15", Arial';
    ctx.fillText('MirrorWAF \u{1F5A5}', 4, 24);
    ctx.font = '13.5px Georgia';
    ctx.fillStyle = 'rgba(102,204,0,0.72)';
    ctx.fillText('MirrorWAF \u{1F5A5}', 6, 44);
    const imageData = ctx.getImageData(0, 0, 280, 64).data;
    const pixels = Array.from(imageData.slice(0, 4000));
    return { hash: sha256HexSync(JSON.stringify(pixels)) };
  }, null);
}

function audioFingerprintOnce() {
  return safe(() => {
    const Ctx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (!Ctx) return null;
    const ctx = new Ctx(1, 44100, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50;
    comp.knee.value = 40;
    comp.ratio.value = 12;
    comp.attack.value = 0;
    comp.release.value = 0.25;
    osc.connect(comp);
    comp.connect(ctx.destination);
    osc.start(0);
    const rendered = ctx.startRendering();
    // startRendering синхронно недоступен — используем oncomplete
    return new Promise((resolve) => {
      rendered.then((buffer) => {
        const data = buffer.getChannelData(0);
        let sum = 0;
        for (let i = 4500; i < 5000; i += 1) sum += Math.abs(data[i]);
        resolve(sha256HexSync(String(sum)));
      }).catch(() => resolve(null));
    });
  }, null);
}

function webglInfo() {
  return safe(() => {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return { available: false };
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const vendor = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
    const renderer = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);

    // Рендер сцены для хэша изображения
    const draw = () => {
      gl.clearColor(0.4, 0.6, 0.9, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      const vsSrc = 'attribute vec2 p; void main(){ gl_Position = vec4(p, 0.0, 1.0); }';
      const fsSrc = 'precision mediump float; void main(){ gl_FragColor = vec4(0.9, 0.5, 0.2, 1.0); }';
      const compile = (type, src) => {
        const shader = gl.createShader(type);
        gl.shaderSource(shader, src);
        gl.compileShader(shader);
        return shader;
      };
      const vs = compile(gl.VERTEX_SHADER, vsSrc);
      const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
      const prog = gl.createProgram();
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);
      gl.useProgram(prog);
      const buffer = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
      const loc = gl.getAttribLocation(prog, 'p');
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    };
    draw();
    const pixels = new Uint8Array(gl.drawingBufferWidth * gl.drawingBufferHeight * 4);
    gl.readPixels(0, 0, gl.drawingBufferWidth, gl.drawingBufferHeight, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    const imageHash = sha256HexSync(Array.from(pixels.slice(0, 2000)).join(','));

    const params = [];
    const paramNames = ['MAX_TEXTURE_SIZE', 'MAX_RENDERBUFFER_SIZE', 'MAX_VERTEX_ATTRIBS', 'MAX_VARYING_VECTORS', 'ALIASED_LINE_WIDTH_RANGE', 'ALIASED_POINT_SIZE_RANGE'];
    paramNames.forEach((name) => {
      const value = gl.getParameter(gl[name]);
      params.push(name + '=' + JSON.stringify(value));
    });
    const paramsHash = sha256HexSync(params.join('|'));
    const lose = gl.getExtension('WEBGL_lose_context');
    if (lose) lose.loseContext();
    return {
      available: true,
      vendor: String(vendor),
      renderer: String(renderer),
      imageHash,
      paramsHash,
    };
  }, { available: false });
}

function clientRectsInfo() {
  return safe(() => {
    const host = document.createElement('div');
    host.setAttribute('style', 'position:absolute;left:-9999px;top:-9999px;font-size:36px;font-family:serif;');
    host.innerHTML = '<span style="font-family:Georgia">Hello \u041C\u0438\u0440</span>'
      + '<b style="font-family:Arial">Hello \u041C\u0438\u0440</b>'
      + '<i style="font-family:Times New Roman">Hello \u041C\u0438\u0440</i>';
    document.body.appendChild(host);
    const rects = [];
    host.querySelectorAll('span,b,i').forEach((el) => {
      const r = el.getBoundingClientRect();
      rects.push(r.left, r.top, r.width, r.height, r.right, r.bottom);
    });
    document.body.removeChild(host);
    return {
      hash: sha256HexSync(rects.map((v) => v.toFixed(4)).join(';')),
      sample: rects.slice(0, 24).map((v) => Math.round(v * 10000) / 10000),
    };
  }, { hash: null, sample: [] });
}

function detectFonts() {
  return safe(() => {
    const canvas = document.createElement('canvas');
    canvas.width = 240;
    canvas.height = 40;
    const ctx = canvas.getContext('2d');
    const measure = (font) => {
      ctx.clearRect(0, 0, 240, 40);
      ctx.font = '32px "' + font + '", monospace';
      return [ctx.measureText(FONT_TEST_STRING).width, ctx.measureText(FONT_TEST_STRING).ascent, ctx.measureText(FONT_TEST_STRING).descent];
    };
    const baseline = measure('__nonexistent_font__');
    return FONT_PROBE_LIST.filter((font) => {
      const [w, a, d] = measure(font);
      return w !== baseline[0] || a !== baseline[1] || d !== baseline[2];
    });
  }, []);
}

async function collectWebrtcIps() {
  const candidates = [];
  if (typeof RTCPeerConnection === 'undefined') return candidates;
  try {
    const pc = new RTCPeerConnection({ iceServers: STUN_SERVERS.map((url) => ({ urls: url })) });
    pc.createDataChannel('probe');
    pc.onicecandidate = (event) => {
      if (event.candidate && event.candidate.candidate) candidates.push(event.candidate.candidate);
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise((resolve) => {
      const done = () => resolve();
      if (pc.iceGatheringState === 'complete') done();
      else pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') done(); };
      setTimeout(done, 4000);
    });
    pc.close();
  } catch (err) {
    /* сбор кандидатов не удался — вернём что успели */
  }
  return candidates;
}

function extractIpsFromCandidates(candidateStrings) {
  const ipRegex = /((?:\d{1,3}\.){3}\d{1,3})|([a-f0-9]{1,4}(?::[a-f0-9]{0,4}){2,7})/i;
  const found = new Set();
  candidateStrings.forEach((line) => {
    const m = line.match(ipRegex);
    if (m) found.add(m[0]);
  });
  return Array.from(found);
}

function basicSignals() {
  return safe(() => {
    const nav = navigator;
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
    const offsetGetter = new Date().getTimezoneOffset();
    const uaData = nav.userAgentData
      ? {
          platform: nav.userAgentData.platform || null,
          mobile: !!nav.userAgentData.mobile,
          brands: nav.userAgentData.brands.map((b) => b.brand + ' ' + b.version),
        }
      : null;
    return {
      user_agent: nav.userAgent,
      platform: nav.platform || null,
      ua_data: uaData,
      language: nav.language || null,
      languages: Array.isArray(nav.languages) ? nav.languages.slice(0, 16) : null,
      timezone: tz,
      timezone_offset_min: offsetGetter,
      screen: {
        width: screen.width,
        height: screen.height,
        avail_width: screen.availWidth,
        avail_height: screen.availHeight,
        outer_width: window.outerWidth,
        outer_height: window.outerHeight,
        inner_width: window.innerWidth,
        inner_height: window.innerHeight,
        uniform: Number.isInteger(screen.width) && Number.isInteger(screen.height),
        pixel_ratio: window.devicePixelRatio || 1,
      },
      webrtc_ips: [],
    };
  }, null);
}

function probeAutomation() {
  return safe(() => {
    const markers = [];
    if (navigator.webdriver === true) markers.push('navigator.webdriver=true');
    const winKeys = ['__playwright', '__pw_manual', '__PW_inspect', 'domAutomation', 'domAutomationController', '_phantom', 'callPhantom', '_selenium', '__nightmare'];
    winKeys.forEach((k) => {
      if (k in window && window[k] !== undefined) markers.push('window.' + k);
    });
    if (Object.keys(window).some((k) => k.startsWith('cdc_') || k.startsWith('$cdc_'))) {
      markers.push('cdc_chromedriver');
    }
    return {
      webdriver: navigator.webdriver === true,
      markers,
    };
  }, { webdriver: false, markers: [] });
}

function probeNativeLies() {
  return safe(() => {
    const lies = [];
    const checks = [
      ['Canvas.toDataURL', HTMLCanvasElement && HTMLCanvasElement.prototype && HTMLCanvasElement.prototype.toDataURL],
      ['Canvas2D.getImageData', CanvasRenderingContext2D && CanvasRenderingContext2D.prototype && CanvasRenderingContext2D.prototype.getImageData],
      ['WebGL.getParameter', typeof WebGLRenderingContext !== 'undefined' && WebGLRenderingContext.prototype && WebGLRenderingContext.prototype.getParameter],
      ['Date.getTimezoneOffset', Date.prototype && Date.prototype.getTimezoneOffset],
      ['Intl.resolvedOptions', Intl && Intl.DateTimeFormat && Intl.DateTimeFormat.prototype && Intl.DateTimeFormat.prototype.resolvedOptions],
      ['navigator.sendBeacon', navigator && navigator.sendBeacon],
    ];
    checks.forEach(([label, fn]) => {
      if (typeof fn !== 'function') return;
      try {
        const src = Function.prototype.toString.call(fn);
        if (!src.includes('[native code]')) lies.push(label);
      } catch (e) {
        lies.push(label + ':err');
      }
    });
    return lies;
  }, []);
}

async function probeWorkerConsistency(base) {
  if (typeof Worker === 'undefined' || typeof Blob === 'undefined') {
    return { supported: false, mismatches: [] };
  }
  return safeAsync(async () => {
    const code = `
      self.onmessage = () => {
        const tz = (typeof Intl !== 'undefined' && Intl.DateTimeFormat)
          ? (Intl.DateTimeFormat().resolvedOptions().timeZone || null)
          : null;
        self.postMessage({
          user_agent: navigator.userAgent || null,
          platform: navigator.platform || null,
          language: navigator.language || null,
          languages: Array.isArray(navigator.languages) ? navigator.languages.slice(0, 16) : null,
          hardware_concurrency: navigator.hardwareConcurrency || null,
          timezone: tz,
        });
      };
    `;
    const url = URL.createObjectURL(new Blob([code], { type: 'application/javascript' }));
    const worker = new Worker(url);
    try {
      const data = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('worker timeout')), 2500);
        worker.onmessage = (ev) => { clearTimeout(timer); resolve(ev.data); };
        worker.onerror = (err) => { clearTimeout(timer); reject(err); };
        worker.postMessage('go');
      });
      const mismatches = [];
      if (data.user_agent && base.user_agent && data.user_agent !== base.user_agent) mismatches.push('user_agent');
      if (data.platform && base.platform && data.platform !== base.platform) mismatches.push('platform');
      if (data.timezone && base.timezone && data.timezone !== base.timezone) mismatches.push('timezone');
      if (data.language && base.language && data.language.split('-')[0].toLowerCase() !== base.language.split('-')[0].toLowerCase()) {
        mismatches.push('language');
      }
      const winCores = safe(() => navigator.hardwareConcurrency || null, null);
      if (data.hardware_concurrency && winCores && data.hardware_concurrency !== winCores) {
        mismatches.push('hardware_concurrency');
      }
      return {
        supported: true,
        mismatches,
        worker_timezone: data.timezone,
        worker_language: data.language,
        worker_platform: data.platform,
      };
    } finally {
      worker.terminate();
      URL.revokeObjectURL(url);
    }
  }, { supported: false, mismatches: [] });
}

async function collectTelemetry() {
  const base = basicSignals();
  if (!base) throw new Error('базовые сигналы недоступны');

  const canvas1 = canvasFingerprintOnce();
  const canvas2 = canvasFingerprintOnce();
  const webgl = webglInfo();
  const rects = clientRectsInfo();
  const fonts = detectFonts();
  const automation = probeAutomation();
  const nativeLies = probeNativeLies();

  const [audio1, audio2, candidates, workerProbe, geoPerm] = await Promise.all([
    audioFingerprintOnce(),
    audioFingerprintOnce(),
    collectWebrtcIps(),
    probeWorkerConsistency(base),
    safeAsync(async () => {
      if (!navigator.permissions || !navigator.permissions.query) return null;
      const st = await navigator.permissions.query({ name: 'geolocation' });
      return st ? String(st.state) : null;
    }, null),
  ]);

  const devices = await safeAsync(async () => {
    const list = await navigator.mediaDevices.enumerateDevices();
    const counts = {};
    list.forEach((d) => { counts[d.kind] = (counts[d.kind] || 0) + 1; });
    return {
      counts,
      labelsExposed: list.some((d) => d.label && d.label.length > 0),
    };
  }, { counts: {}, labelsExposed: false });

  const voices = safe(() => {
    const list = speechSynthesis.getVoices();
    return list.map((v) => v.name + ' (' + v.lang + ')');
  }, []);
  const voiceLocales = safe(() => Array.from(new Set(speechSynthesis.getVoices().map((v) => v.lang))), []);

  base.webrtc_ips = extractIpsFromCandidates(candidates);
  base.extended = {
    canvas_hash_first: canvas1 ? canvas1.hash : null,
    canvas_hash_second: canvas2 ? canvas2.hash : null,
    canvas_noise: canvas1 && canvas2 ? canvas1.hash !== canvas2.hash : null,
    audio_hash_first: audio1,
    audio_hash_second: audio2,
    audio_noise: audio1 && audio2 ? audio1 !== audio2 : null,
    webgl_vendor: webgl.available ? webgl.vendor : null,
    webgl_renderer: webgl.available ? webgl.renderer : null,
    webgl_image_hash: webgl.available ? webgl.imageHash : null,
    webgl_params_hash: webgl.available ? webgl.paramsHash : null,
    fonts_detected: fonts,
    client_rects_hash: rects.hash,
    client_rects_sample: rects.sample,
    media_devices: devices.counts,
    media_device_labels_exposed: devices.labelsExposed,
    speech_voices: voices,
    voice_locales: voiceLocales,
    hardware_concurrency: safe(() => navigator.hardwareConcurrency || null, null),
    device_memory_gb: safe(() => navigator.deviceMemory || null, null),
    color_depth: safe(() => screen.colorDepth, null),
    do_not_track: safe(() => navigator.doNotTrack, null),
    webdriver: automation.webdriver,
    automation_markers: automation.markers,
    native_lies: nativeLies,
    worker_mismatches: workerProbe.mismatches || [],
    worker_timezone: workerProbe.worker_timezone || null,
    worker_language: workerProbe.worker_language || null,
    webrtc_api_present: typeof RTCPeerConnection !== 'undefined',
    beacon_api_present: typeof navigator.sendBeacon === 'function',
    intl_locale: safe(() => Intl.DateTimeFormat().resolvedOptions().locale || null, null),
    intl_number_sample: safe(() => new Intl.NumberFormat().format(12345.67), null),
    intl_date_sample: safe(() => new Intl.DateTimeFormat().format(new Date(Date.UTC(2026, 0, 15, 12, 0, 0))), null),
    permissions_geo: geoPerm,
    history_length: safe(() => window.history.length, null),
  };
  return base;
}

async function sendTelemetry() {
  const telemetry = await collectTelemetry();
  const headers = { 'Content-Type': 'application/json' };
  // Одноразовый токен прогона: стенд за публичным туннелем принимает срез только от своей страницы.
  // Значение лежит в <meta name="stand-token">: подстановка по тексту страницы не задевает JS-имена.
  const meta = document.querySelector('meta[name="stand-token"]');
  const token = meta ? meta.content.trim() : '';
  if (token && token !== '__STAND_TOKEN__') headers['X-Stand-Token'] = token;
  const response = await fetch('/api/telemetry', {
    method: 'POST',
    headers,
    body: JSON.stringify(telemetry),
  });
  if (!response.ok) {
    const text = await response.text();
    throw new Error('сервер отклонил телеметрию: ' + response.status + ' ' + text.slice(0, 300));
  }
  return { telemetry, report: await response.json() };
}

window.MirrorWAF = { sendTelemetry, collectTelemetry, sha256Hex };
