/* SentryIQ caches public static assets only. Never cache pages, API responses, or private user content. */
'use strict';
const CACHE_NAME = 'sentryiq-static-v1';
const STATIC_ASSETS = ['./assets/css/sentryiq.css','./assets/images/sentryiq-icon.png','./assets/images/sentryiq-logo-wide.webp'];
self.addEventListener('install', event => { event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(STATIC_ASSETS))); });
self.addEventListener('activate', event => { event.waitUntil((async () => { const names = await caches.keys(); await Promise.all(names.filter(name => name.startsWith('sentryiq-static-') && name !== CACHE_NAME).map(name => caches.delete(name))); await self.clients.claim(); })()); });
self.addEventListener('fetch', event => { const request = event.request; if (request.method !== 'GET') return; const url = new URL(request.url); if (url.origin !== self.location.origin) return; const allowed = STATIC_ASSETS.some(asset => url.pathname === new URL(asset, self.registration.scope).pathname); if (!allowed) return; event.respondWith((async () => { const cache = await caches.open(CACHE_NAME); const cached = await cache.match(request); if (cached) return cached; const response = await fetch(request); if (response.ok && response.type === 'basic') await cache.put(request, response.clone()); return response; })()); });
