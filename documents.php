<?php

declare(strict_types=1);

require_once __DIR__ . '/security_bootstrap.php';
sentryiq_security_bootstrap();

header('Location: vault_browser_login.php', true, 302);
exit;
