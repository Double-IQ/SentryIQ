<?php
declare(strict_types=1);
function pwaCheck(bool $condition, string $message): void { if (!$condition) throw new RuntimeException($message); }
$root = dirname(__DIR__);
$index = file_get_contents($root . '/index.php');
$manifest = file_get_contents($root . '/manifest.webmanifest');
$worker = file_get_contents($root . '/service-worker.js');
$registration = file_get_contents($root . '/assets/js/pwa-register.js');
$apache = file_get_contents($root . '/.htaccess');
foreach ([$index, $manifest, $worker, $registration, $apache] as $content) pwaCheck(is_string($content), 'A PWA source file is unreadable.');
$data = json_decode($manifest, true, 512, JSON_THROW_ON_ERROR);
pwaCheck(($data['start_url'] ?? '') === './index.php', 'PWA must open the existing app entry point.');
pwaCheck(($data['scope'] ?? '') === './' && ($data['display'] ?? '') === 'standalone', 'PWA scope/display is invalid.');
pwaCheck(is_file($root . '/assets/images/sentryiq-icon.png'), 'PWA icon is missing.');
pwaCheck(str_contains($apache, 'AddType application/manifest+json .webmanifest'), 'Apache must serve the manifest with its registered MIME type.');
pwaCheck(str_contains($index, '<link rel="manifest" href="manifest.webmanifest">'), 'Index must link the manifest.');
pwaCheck(str_contains($index, 'assets/js/pwa-register.js'), 'Index must register the service worker.');
pwaCheck(str_contains($registration, "navigator.serviceWorker.register('./service-worker.js'"), 'Registration must be same-origin.');
pwaCheck(str_contains($worker, 'const STATIC_ASSETS = ['), 'Worker must use an explicit asset allowlist.');
pwaCheck(str_contains($worker, "if (request.method !== 'GET') return;"), 'Worker must ignore state-changing requests.');
pwaCheck(str_contains($worker, 'if (!allowed) return;'), 'Worker must bypass pages, APIs and user content.');
pwaCheck(!str_contains($worker, 'index.php') && !str_contains($worker, 'documents.php') && !str_contains($worker, 'gallery.php'), 'Worker must not cache authenticated pages.');
echo "Privacy-safe installable PWA shell checks passed.\n";
