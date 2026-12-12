<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
sentryiq_security_bootstrap();

header('Location: ../../vault_browser_login.php', true, 302);
exit;
