// 서비스 워커 — 앱 화면·악보 보기 프로그램을 기기에 보관해 인터넷 없이도 앱이 열리게 함 (악보 파일 보관은 index.html의 IndexedDB가 담당)
var CACHE = 'wsl-app-v2';   // v2(2026-12-06): 망가졌을 수 있는 예전 보관함(v1)을 지우고 새로 만듦

// 처음 설치할 때 미리 보관할 것
var CORE = ['/', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png', '/apple-touch-icon.png'];
var CDN = [
  'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js',
  'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js'
];
// 바뀌지 않는 외부 파일(악보 보기 프로그램, 글꼴) — 한 번 받으면 보관본 사용
var CDN_HOSTS = ['cdnjs.cloudflare.com', 'fonts.googleapis.com', 'fonts.gstatic.com'];

self.addEventListener('install', function (e) {
  // ★ 보관함이 답하지 않아도 설치는 15초 안에 끝냄 (망가진 예전 보관 장치를 새 것으로 바꿀 수 있게)
  e.waitUntil(within(caches.open(CACHE).then(function (c) {
    return c.addAll(CORE).then(function () {
      // 외부 파일은 하나가 실패해도 설치는 계속
      return Promise.all(CDN.map(function (u) { return c.add(new Request(u, { mode: 'cors' })).catch(function () {}); }));
    });
  }), 15000));
  self.skipWaiting();
});

self.addEventListener('activate', function (e) {
  e.waitUntil(within(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (k) { return k !== CACHE; }).map(function (k) { return caches.delete(k); }));
  }), 5000).then(function () { return self.clients.claim(); }));
});

self.addEventListener('fetch', function (e) {
  var req = e.request;
  if (req.method !== 'GET') return;               // /api/gas (POST)는 손대지 않음
  var url = new URL(req.url);

  // 앱 화면: 인터넷이 되면 항상 최신 화면(새 버전 자동 적용), 안 되거나 4초 넘게 걸리면 보관본
  if (req.mode === 'navigate') {
    // ★ 앱 화면('/')만 보관 — 개인정보처리방침 같은 다른 페이지를 앱 화면 자리에 보관하지 않게
    if (url.pathname === '/' || url.pathname === '/index.html') e.respondWith(networkFirst(req));
    return;
  }
  if (url.origin === self.location.origin) {
    if (url.pathname.indexOf('/api/') === 0) return;
    e.respondWith(staleWhileRevalidate(req));
    return;
  }
  if (CDN_HOSTS.indexOf(url.hostname) >= 0) {
    e.respondWith(cacheFirst(req));
  }
});

// ★ 보관함(Cache Storage)이 망가져 답하지 않아도 화면이 멈추지 않게 — 보관함은 ms 안에 답이 없으면 없는 셈 친다
//   (2026-12-06 컴퓨터에서 "실행할 때마다 빈 화면, Ctrl+Shift+R이면 열림" 증상의 원인)
function within(p, ms) {
  return Promise.race([
    Promise.resolve(p).catch(function () { return null; }),
    new Promise(function (resolve) { setTimeout(function () { resolve(null); }, ms); })
  ]);
}
function store(key, res) {   // 보관은 기다리지 않음 (실패해도 화면과 무관)
  caches.open(CACHE).then(function (c) { return c.put(key, res); }).catch(function () {});
}

function networkFirst(req) {
  var net = fetch(req);   // 인터넷 요청은 보관함과 상관없이 바로 시작
  net.then(function (res) { if (res && res.ok) store('/', res.clone()); }).catch(function () {});
  var timeout = new Promise(function (resolve) { setTimeout(resolve, 4000); });
  return Promise.race([net.catch(function () { return null; }), timeout]).then(function (res) {
    if (res) return res;
    // 인터넷이 안 되거나 4초 넘게 걸림 → 보관본 (보관함도 2초 안에 답이 없으면 계속 인터넷을 기다림)
    return within(caches.match('/'), 2000).then(function (hit) { return hit || net; });
  });
}

function staleWhileRevalidate(req) {
  return within(caches.match(req), 2000).then(function (hit) {
    var net = fetch(req).then(function (res) {
      if (res && res.ok) store(req, res.clone());
      return res;
    });
    if (hit) { net.catch(function () {}); return hit; }
    return net;
  });
}

function cacheFirst(req) {
  return within(caches.match(req), 2000).then(function (hit) {
    if (hit) return hit;
    return fetch(req).then(function (res) {
      if (res && (res.ok || res.type === 'opaque')) store(req, res.clone());
      return res;
    });
  });
}
