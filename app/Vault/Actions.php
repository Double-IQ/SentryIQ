<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
require_once dirname(__DIR__) . '/Security/BoundedLog.php';
require_once __DIR__ . '/SettingsInput.php';
require_once __DIR__ . '/RecordFieldLimits.php';
sentryiq_security_bootstrap();
sentryiq_require_auth();
sentryiq_require_csrf();

$configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
$config = is_file($configFile) ? require $configFile : [];
$dataDir = is_array($config) ? rtrim((string)($config['data_dir'] ?? ''), '/') : '';
if ($dataDir === '' || !is_file($dataDir . '/vault_engine.php')) { http_response_code(503); exit('SentryIQ secure runtime is unavailable.'); }
require_once $dataDir . '/vault_engine.php';
require_once $dataDir . '/vault_icon_cache.php';

function vault_action_diagnostic(string $stage, array $details = []): void
{
    $dataFile = defined('SENTRYIQ_DIAGNOSTIC_LOG') ? SENTRYIQ_DIAGNOSTIC_LOG : '';
    $directory = defined('SENTRYIQ_DATA_DIR') ? SENTRYIQ_DATA_DIR : '';
    if ($directory === '' || $dataFile === '' || !is_dir($directory)) return;
    $record = ['timestamp'=>date('c'),'stage'=>$stage,'php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI];
    foreach ($details as $key => $value) if (is_scalar($value) || $value === null) $record[$key] = $value;
    $line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if (is_string($line)) { try { \SentryIQ\Security\BoundedLog::append($dataFile, $line . PHP_EOL); } catch (Throwable) {} }
}

function save_passwords(array $records): bool
{
    $masterKey = $_SESSION['master_key'] ?? null;
    if (!is_string($masterKey) || strlen($masterKey) !== 32) { vault_action_diagnostic('VAULT_SAVE_FAILURE', ['reason'=>'master_key_unavailable','record_count'=>count($records)]); return false; }
    try {
        vault_action_diagnostic('VAULT_SAVE_STARTED', ['record_count'=>count($records),'data_file'=>DATA_FILE]);
        $parts = vault_read_envelope();
        $saved = vault_write_encrypted_records($records, $masterKey, $parts['kdf']);
        if (!$saved) { vault_action_diagnostic('VAULT_SAVE_FAILURE', ['reason'=>'vault_write_encrypted_records_returned_false','record_count'=>count($records)]); return false; }
        vault_action_diagnostic('VAULT_SAVE_COMPLETED', ['record_count'=>count($records)]); return true;
    } catch (Throwable $exception) {
        vault_action_diagnostic('VAULT_SAVE_FAILURE', ['reason'=>'exception','exception_class'=>$exception::class,'exception_message'=>$exception->getMessage(),'line'=>$exception->getLine(),'record_count'=>count($records)]);
        error_log('SentryIQ vault save failure: ' . $exception::class . ': ' . $exception->getMessage()); return false;
    }
}

function vault_action_folder_for_category(array $passwords, string $category, string $folder): string
{
    $category = trim($category);
    $folder = trim($folder);
    if ($category === '' || $folder === '') return '';
    foreach ($passwords as $entry) {
        if (($entry['type'] ?? '') !== 'system_config' || !is_array($entry['folders'] ?? null)) continue;
        foreach ($entry['folders'] as $folderCategory => $folderList) {
            if (!is_string($folderCategory) || !is_array($folderList) || strcasecmp(trim($folderCategory), $category) !== 0) continue;
            foreach ($folderList as $allowedFolder) if (strcasecmp(trim((string)$allowedFolder), $folder) === 0) return trim((string)$allowedFolder);
        }
    }
    return '';
}

$actionInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'action', 16);
$action = $actionInput === false ? '' : $actionInput;
$passwords = load_passwords();
if ($passwords === false) { sentryiq_lock_vault(); http_response_code(503); exit('Vault unavailable.'); }

if ($action === 'add_category') {
    $categoryInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'category', 200);
    $category = $categoryInput === false ? '' : trim($categoryInput);
    if ($category === '' || strlen($category) > 50 || !preg_match('/^[\p{L}\p{N}][\p{L}\p{N} ._&()\-]{0,49}$/u', $category)) {
        http_response_code(422); header('Content-Type: application/json; charset=utf-8'); echo json_encode(['status'=>'error','message'=>'Please enter a valid category name.']); exit;
    }
    $categoryKey = function_exists('mb_strtolower') ? mb_strtolower($category, 'UTF-8') : strtolower($category);
    $foundConfig = false;
    $categories = [];
    foreach ($passwords as $index => $entry) {
        if (($entry['type'] ?? '') !== 'system_config') continue;
        $foundConfig = true;
        $existing = is_array($entry['categories'] ?? null) ? $entry['categories'] : [];
        $categories = array_values(array_unique(array_filter(array_map(static fn($value): string => trim((string)$value), $existing), static fn(string $value): bool => $value !== '')));
        foreach ($categories as $existingCategory) {
            $existingKey = function_exists('mb_strtolower') ? mb_strtolower($existingCategory, 'UTF-8') : strtolower($existingCategory);
            if ($existingKey === $categoryKey) { http_response_code(409); header('Content-Type: application/json; charset=utf-8'); echo json_encode(['status'=>'error','message'=>'That category already exists.']); exit; }
        }
        $categories[] = $category;
        natcasesort($categories); $categories = array_values($categories);
        $passwords[$index]['categories'] = $categories;
        break;
    }
    if (!$foundConfig) $passwords[] = ['id'=>'sys_config_node','type'=>'system_config','categories'=>[$category]];
    if (!save_passwords($passwords)) { http_response_code(500); header('Content-Type: application/json; charset=utf-8'); echo json_encode(['status'=>'error','message'=>'Unable to save the category.']); exit; }
    log_security_event('VAULT_CATEGORY_CREATED', get_visitor_ip(), $_SESSION['app_username'] ?? 'unknown', ['category'=>$category]);
    header('Content-Type: application/json; charset=utf-8'); echo json_encode(['status'=>'ok','category'=>$category]); exit;
}

if ($action === 'add') {
    $labelInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'label', 800);
    $usernameInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'username', 2048);
    $passwordInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'password', 4096);
    $urlInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'url', 2048);
    $notesInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'notes', 40000);
    $categoryInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'category', 50);
    $folderInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'folder', 400);
    $folderContextInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'vault_folder_context', 400);
    if ($labelInput === false || $usernameInput === false || $passwordInput === false || $urlInput === false
        || $notesInput === false || $categoryInput === false || $folderInput === false || $folderContextInput === false) {
        header('Location: index.php?status=error&pane=add'); exit;
    }
    $label = trim($labelInput); $username = trim($usernameInput); $password = $passwordInput;
    $rawUrl = trim($urlInput); $notes = trim($notesInput); $category = trim($categoryInput);
    $folder = trim($folderInput); $folderContext = trim($folderContextInput);
    if ($folder === '' && $folderContext !== '') $folder = $folderContext;
    $validCategories = [];
    foreach ($passwords as $entry) if (($entry['type'] ?? '') === 'system_config' && is_array($entry['categories'] ?? null)) $validCategories = array_values(array_filter(array_map('strval', $entry['categories'])));
    if ($category === '' || !in_array($category, $validCategories, true)) { header('Location: index.php?status=error&pane=add'); exit; }
    if ($folder !== '') { $folder = vault_action_folder_for_category($passwords, $category, $folder); if ($folder === '') { header('Location: index.php?status=error&pane=add'); exit; } }

    $url = $rawUrl === '' ? '' : vault_validate_url($rawUrl);
    if ($label === '' || $password === '' || $url === false) { header('Location: index.php?status=error&pane=add'); exit; }

    $entryId = bin2hex(random_bytes(16));
    $icon = ['icon_type'=>null,'icon_path'=>null,'icon_source'=>null,'icon_fetched_at'=>null];
    if ($url !== '') $icon = cache_vault_icon($url, $entryId);
    $passwords[] = ['id'=>$entryId,'label'=>$label,'category'=>$category,'folder'=>$folder,'username'=>$username,'password'=>$password,'url'=>$url,'notes'=>$notes,'icon_type'=>$icon['icon_type'],'icon_path'=>$icon['icon_path'],'icon_source'=>$icon['icon_source'],'icon_fetched_at'=>$icon['icon_fetched_at'],'created_at'=>date('c'),'updated_at'=>null];
    if (!save_passwords($passwords)) { header('Location: index.php?status=error&pane=add'); exit; }
    log_security_event('VAULT_RECORD_CREATED', get_visitor_ip(), $_SESSION['app_username'] ?? 'unknown', ['entry_id'=>$entryId,'category'=>$category,'folder'=>$folder]);
    $redirect = 'index.php?status=saved&pane=records&vault_view=' . rawurlencode($category);
    if ($folder !== '') $redirect .= '&vault_folder=' . rawurlencode($folder);
    header('Location: ' . $redirect); exit;
}

if ($action === 'edit') {
    $entryIdInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'entry_id', 32);
    $labelInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'label', 200);
    $usernameInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'username', 512);
    $passwordInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'password', 4096);
    $urlInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'url', 2048);
    $notesInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'notes', 10000);
    $categoryInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'category', 50);
    $folderInput = \SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'folder', 100);
    if ($entryIdInput === false || $labelInput === false || $usernameInput === false || $passwordInput === false
        || $urlInput === false || $notesInput === false || $categoryInput === false || $folderInput === false) {
        header('Location: index.php?status=error&pane=view'); exit;
    }
    $entryId = trim($entryIdInput); $label = trim($labelInput); $username = trim($usernameInput);
    $password = $passwordInput; $rawUrl = trim($urlInput); $notes = trim($notesInput);
    $category = trim($categoryInput); $folder = trim($folderInput); $found = false;
    if (\SentryIQ\Vault\RecordFieldLimits::validId($entryId) && \SentryIQ\Vault\RecordFieldLimits::withinLimits($label, $username, $password, $rawUrl, $notes, $category, $folder)) {
        foreach ($passwords as $index => $item) {
            if (($item['id'] ?? '') !== $entryId) continue; $found = true; $oldUrl = (string)($item['url'] ?? ''); $urlCandidate = \SentryIQ\Vault\RecordFieldLimits::optionalUrlInput($rawUrl);
            $newUrl = $urlCandidate === false ? false : ($urlCandidate === '' ? '' : vault_validate_url($urlCandidate)); if ($newUrl === false) { header('Location: index.php?status=error&pane=view'); exit; }
            $validCategories=[]; foreach ($passwords as $entry) if (($entry['type'] ?? '') === 'system_config' && is_array($entry['categories'] ?? null)) $validCategories=array_values(array_filter(array_map('strval',$entry['categories']))); if ($category !== '' && !in_array($category,$validCategories,true)) $category='';
            if ($category === '') $folder = ''; elseif ($folder !== '') { $folder = vault_action_folder_for_category($passwords, $category, $folder); if ($folder === '') $folder = ''; }
            $passwords[$index]['label']=$label; $passwords[$index]['category']=$category; $passwords[$index]['folder']=$folder; $passwords[$index]['username']=$username; $passwords[$index]['password']=$password; $passwords[$index]['url']=$newUrl; $passwords[$index]['notes']=$notes;
            if ($newUrl !== $oldUrl) { $oldIcon=(string)($item['icon_path'] ?? ''); if ($oldIcon!=='' && is_file($oldIcon) && str_starts_with($oldIcon,SENTRYIQ_DATA_DIR.'/vault_icons/')) @unlink($oldIcon); $icon=['icon_type'=>null,'icon_path'=>null,'icon_source'=>null,'icon_fetched_at'=>null]; if ($newUrl!=='') $icon=cache_vault_icon($newUrl,$entryId); $passwords[$index]['icon_type']=$icon['icon_type']; $passwords[$index]['icon_path']=$icon['icon_path']; $passwords[$index]['icon_source']=$icon['icon_source']; $passwords[$index]['icon_fetched_at']=$icon['icon_fetched_at']; }
            $passwords[$index]['updated_at']=date('c'); break;
        }
    }
    if (!$found || !save_passwords($passwords)) { header('Location: index.php?status=error&pane=view'); exit; }
    log_security_event('VAULT_RECORD_UPDATED', get_visitor_ip(), $_SESSION['app_username'] ?? 'unknown', ['entry_id'=>$entryId]); header('Location: index.php?status=updated&pane=view'); exit;
}

if ($action === 'delete') {
    $entryIdInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'entry_id', 32); $entryId=$entryIdInput===false?'':trim($entryIdInput); if (!\SentryIQ\Vault\RecordFieldLimits::validId($entryId)) { header('Location: index.php?status=error&pane=view'); exit; }
    $found=false; foreach ($passwords as $index=>$item) { if (($item['id'] ?? '') !== $entryId) continue; $found=true; $icon=(string)($item['icon_path'] ?? ''); if ($icon!=='' && is_file($icon) && str_starts_with($icon,SENTRYIQ_DATA_DIR.'/vault_icons/')) @unlink($icon); unset($passwords[$index]); break; }
    if (!$found || !save_passwords(array_values($passwords))) { header('Location: index.php?status=error&pane=view'); exit; }
    log_security_event('VAULT_RECORD_DELETED',get_visitor_ip(),$_SESSION['app_username'] ?? 'unknown',['entry_id'=>$entryId]); header('Location: index.php?status=deleted&pane=view'); exit;
}

if ($action === 'save_settings') {
    sentryiq_require_fresh_auth();

    $usernameInput = \SentryIQ\Vault\SettingsInput::boundedString($_POST, 'app_username', 64);
    $emailInput = \SentryIQ\Vault\SettingsInput::boundedString($_POST, 'two_fa_email_field', 254);
    $imapPasswordInput = \SentryIQ\Vault\SettingsInput::boundedString($_POST, 'imap_password_field', 4096);
    $baseUrlInput = \SentryIQ\Vault\SettingsInput::boundedString($_POST, 'base_url_field', 2048);
    $directoryInput = \SentryIQ\Vault\SettingsInput::boundedString($_POST, 'data_directory', 4096);
    if ($usernameInput === false || $emailInput === false || $imapPasswordInput === false
        || $baseUrlInput === false || $directoryInput === false) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }
    $username = trim($usernameInput);
    $email = filter_var(trim($emailInput), FILTER_VALIDATE_EMAIL);
    $imapPassword = $imapPasswordInput;
    $requestedBaseUrl = rtrim(trim($baseUrlInput), '/');
    $requestedDirectory = rtrim(trim($directoryInput), '/');
    $baseParts = parse_url($requestedBaseUrl);

    if (!preg_match('/^[A-Za-z0-9._-]{2,64}$/', $username) || !$email) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }

    if (
        !filter_var($requestedBaseUrl, FILTER_VALIDATE_URL) ||
        !is_array($baseParts) ||
        strtolower((string)($baseParts['scheme'] ?? '')) !== 'https' ||
        empty($baseParts['host']) ||
        isset($baseParts['user']) ||
        isset($baseParts['pass'])
    ) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }

    $effectiveDirectory = SENTRYIQ_DATA_DIR;
    $movedDirectory = false;

    if ($requestedDirectory !== '' && $requestedDirectory !== SENTRYIQ_DATA_DIR) {
        try {
            $trustedRequestedDirectory = sentryiq_is_trusted_data_directory($requestedDirectory);
        } catch (Throwable $exception) {
            $trustedRequestedDirectory = false;
        }

        if (!$trustedRequestedDirectory && !is_dir($requestedDirectory)) {
            if (!@mkdir($requestedDirectory, 0700, true)) {
                header('Location: index.php?status=error&pane=settings');
                exit;
            }
            @chmod($requestedDirectory, 0700);
        }

        try {
            $trustedRequestedDirectory = sentryiq_is_trusted_data_directory($requestedDirectory);
        } catch (Throwable $exception) {
            $trustedRequestedDirectory = false;
        }

        if (!$trustedRequestedDirectory) {
            header('Location: index.php?status=error&pane=settings');
            exit;
        }

        $newDir = rtrim($requestedDirectory, '/');
        $ok = true;

        if (!@copy(DATA_FILE, $newDir . '/passwords.enc')) {
            $ok = false;
        }

        if (is_file(LOG_FILE) && !@copy(LOG_FILE, $newDir . '/security_audit.log')) {
            $ok = false;
        }

        if (defined('DIAGNOSTIC_LOG_FILE') && is_file(DIAGNOSTIC_LOG_FILE) && !@copy(DIAGNOSTIC_LOG_FILE, $newDir . '/diagnostic.log')) {
            $ok = false;
        }

        foreach (['vault_engine.php', 'email_template.php', 'vault_icon_cache.php'] as $runtimeFile) {
            if (!@copy(SENTRYIQ_DATA_DIR . '/' . $runtimeFile, $newDir . '/' . $runtimeFile)) {
                $ok = false;
            }
        }

        $oldIconDir = SENTRYIQ_DATA_DIR . '/vault_icons';
        $newIconDir = $newDir . '/vault_icons';

        if (is_dir($oldIconDir)) {
            if (!is_dir($newIconDir) && !@mkdir($newIconDir, 0700, true)) {
                $ok = false;
            }

            if (is_dir($newIconDir)) {
                foreach (@scandir($oldIconDir) ?: [] as $file) {
                    if ($file === '.' || $file === '..') {
                        continue;
                    }

                    $source = $oldIconDir . '/' . $file;
                    $target = $newIconDir . '/' . $file;

                    if (is_file($source) && !@copy($source, $target)) {
                        $ok = false;
                    }

                    if (is_file($target)) {
                        @chmod($target, 0600);
                    }
                }
            }
        } elseif (!is_dir($newIconDir) && !@mkdir($newIconDir, 0700, true)) {
            $ok = false;
        }

        if (
            !$ok ||
            !is_file($newDir . '/passwords.enc') ||
            !is_file($newDir . '/vault_engine.php') ||
            !is_file($newDir . '/email_template.php') ||
            !is_file($newDir . '/vault_icon_cache.php')
        ) {
            header('Location: index.php?status=error&pane=settings');
            exit;
        }

        @chmod($newDir . '/passwords.enc', 0600);
        if (is_file($newDir . '/security_audit.log')) {
            @chmod($newDir . '/security_audit.log', 0600);
        }
        if (is_file($newDir . '/diagnostic.log')) {
            @chmod($newDir . '/diagnostic.log', 0600);
        }
        @chmod($newDir . '/vault_engine.php', 0600);
        @chmod($newDir . '/email_template.php', 0600);
        @chmod($newDir . '/vault_icon_cache.php', 0600);

        $effectiveDirectory = $newDir;
        $movedDirectory = true;
    }

    $updated = false;
    foreach ($passwords as $index => $entry) {
        if (($entry['type'] ?? '') !== 'system_config') {
            continue;
        }

        $passwords[$index]['app_username'] = $username;
        $passwords[$index]['2fa_email'] = $email;
        if ($imapPassword !== '') {
            $passwords[$index]['imap_password'] = $imapPassword;
        }
        $updated = true;
        break;
    }

    if (!$updated) {
        $passwords[] = [
            'id' => 'sys_config_node',
            'type' => 'system_config',
            'app_username' => $username,
            '2fa_email' => $email,
            'imap_password' => $imapPassword,
        ];
    }

    if (!save_passwords($passwords)) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }

    if ($movedDirectory && !@copy(DATA_FILE, $effectiveDirectory . '/passwords.enc')) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }

    if ($movedDirectory) {
        @chmod($effectiveDirectory . '/passwords.enc', 0600);
    }

    $_SESSION['app_username'] = $username;

    $privateConfig = "<?php\nreturn [\n    'installed' => true,\n    'username' => " . var_export($username, true) . ",\n    'two_fa_email' => " . var_export((string)$email, true) . ",\n    'base_url' => " . var_export($requestedBaseUrl, true) . ",\n    'data_dir' => " . var_export($effectiveDirectory, true) . ",\n    'two_fa_token_expiry' => 300,\n];\n";

    if (@file_put_contents($effectiveDirectory . '/sentryiq_config.php', $privateConfig, LOCK_EX) === false) {
        header('Location: index.php?status=error&pane=settings');
        exit;
    }
    @chmod($effectiveDirectory . '/sentryiq_config.php', 0600);

    $pointer = "<?php\nreturn [\n    'data_dir' => " . var_export($effectiveDirectory, true) . ",\n    'base_url' => " . var_export($requestedBaseUrl, true) . ",\n];\n";
    $tmp = dirname(__DIR__, 2) . '/sentryiq_config.php.tmp-' . bin2hex(random_bytes(8));

    if (@file_put_contents($tmp, $pointer, LOCK_EX) === false || !@chmod($tmp, 0600) || !@rename($tmp, $configFile)) {
        @unlink($tmp);
        header('Location: index.php?status=error&pane=settings');
        exit;
    }

    if ($movedDirectory) {
        log_security_event('DATA_DIRECTORY_CHANGED', get_visitor_ip(), $username, [
            'from' => SENTRYIQ_DATA_DIR,
            'to' => $effectiveDirectory,
        ]);
    }

    header('Location: index.php?status=saved&pane=settings');
    exit;
}
http_response_code(400); exit('Invalid vault action.');
