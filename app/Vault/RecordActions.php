<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
sentryiq_security_bootstrap();
sentryiq_require_auth();
sentryiq_require_csrf();

$configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
$config = is_file($configFile) ? require $configFile : [];
$dataDir = is_array($config) ? rtrim((string)($config['data_dir'] ?? ''), '/') : '';
if ($dataDir === '' || !is_file($dataDir . '/vault_engine.php')) { http_response_code(503); exit('SentryIQ secure runtime is unavailable.'); }
require_once $dataDir . '/vault_engine.php';
require_once $dataDir . '/vault_icon_cache.php';

function record_action_diagnostic(string $stage, array $details = []): void
{
    $directory=defined('SENTRYIQ_DATA_DIR')?SENTRYIQ_DATA_DIR:''; $logFile=defined('SENTRYIQ_DIAGNOSTIC_LOG')?SENTRYIQ_DIAGNOSTIC_LOG:''; if($directory===''||$logFile===''||!is_dir($directory))return;
    $record=['timestamp'=>date('c'),'stage'=>$stage,'php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI]; foreach($details as $key=>$value)if(is_scalar($value)||$value===null)$record[$key]=$value; $line=json_encode($record,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE); if(is_string($line)){@file_put_contents($logFile,$line.PHP_EOL,FILE_APPEND|LOCK_EX);@chmod($logFile,0600);}
}
function record_action_save_passwords(array $records): bool
{
    $masterKey=$_SESSION['master_key']??null; if(!is_string($masterKey)||strlen($masterKey)!==32)return false;
    try{$parts=vault_read_envelope();return vault_write_encrypted_records($records,$masterKey,$parts['kdf']);}catch(Throwable $exception){record_action_diagnostic('RECORD_SAVE_FAILURE',['reason'=>'exception','exception_class'=>$exception::class,'exception_message'=>$exception->getMessage()]);error_log('SentryIQ record save failure: '.$exception::class.': '.$exception->getMessage());return false;}
}
$actionInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'action', 32); if ($actionInput === false) { http_response_code(400); exit('Invalid record action.'); } $action=$actionInput; $passwords=load_passwords(); if($passwords===false){sentryiq_lock_vault();http_response_code(503);exit('Vault unavailable.');}
require_once __DIR__ . '/RecordActionNames.php';
require_once __DIR__ . '/RecordActionInput.php';
require_once __DIR__ . '/RecordActionFieldLimits.php';
$entryIdInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'entry_id', 32); if ($entryIdInput === false) { header('Location: index.php?status=error&pane=view'); exit; } $entryId=trim($entryIdInput);
if($action==='edit'){
    $labelInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'label', 800);$usernameInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'username', 2048);$passwordInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'password', 4096);$urlInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'url', 2048);$notesInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'notes', 40000);$categoryInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'category', 200);$folderInput = \\SentryIQ\\Vault\\RecordActionInput::boundedString($_POST, 'folder', 400);
    if (in_array(false, [$labelInput,$usernameInput,$passwordInput,$urlInput,$notesInput,$categoryInput,$folderInput], true)) { header('Location: index.php?status=error&pane=view'); exit; }
    $label=trim($labelInput);$username=trim($usernameInput);$password=$passwordInput;$rawUrl=trim($urlInput);$notes=trim($notesInput);$category=trim($categoryInput);$folder=trim($folderInput);$found=false;
    $category = \SentryIQ\Vault\RecordActionNames::category($passwords, $category);
    if ($category === '') { header('Location: index.php?status=error&pane=view'); exit; }
    if ($folder !== '') {
        $folder = \SentryIQ\Vault\RecordActionNames::folder($passwords, $category, $folder);
        if ($folder === '') { header('Location: index.php?status=error&pane=view'); exit; }
    }
    if (!\SentryIQ\Vault\RecordActionFieldLimits::valid($label, $username, $password, $rawUrl, $notes, $category, $folder)) { header('Location: index.php?status=error&pane=view'); exit; }
    if(\SentryIQ\Vault\RecordActionFieldLimits::validEntryId($entryId)&&$label!==''&&$password!==''){
        foreach ($passwords as $index => $item) {
            if (($item['id'] ?? '') !== $entryId) continue;
            $found = true;
            $oldUrl = (string)($item['url'] ?? '');
            $newUrl = $rawUrl === '' ? '' : vault_validate_url($rawUrl);
            if ($newUrl === false) { header('Location: index.php?status=error&pane=view'); exit; }
            $passwords[$index]['label'] = $label;
            $passwords[$index]['category'] = $category;
            $passwords[$index]['folder'] = $folder;
            $passwords[$index]['username'] = $username;
            $passwords[$index]['password'] = $password;
            $passwords[$index]['url'] = $newUrl;
            $passwords[$index]['notes'] = $notes;
            if ($newUrl !== $oldUrl) {
                $oldIcon = (string)($item['icon_path'] ?? '');
                if ($oldIcon !== '' && is_file($oldIcon) && str_starts_with($oldIcon, SENTRYIQ_DATA_DIR . '/vault_icons/')) @unlink($oldIcon);
                if ($newUrl === '') {
                    $passwords[$index]['icon_type'] = null;
                    $passwords[$index]['icon_path'] = null;
                    $passwords[$index]['icon_source'] = null;
                    $passwords[$index]['icon_fetched_at'] = null;
                } else {
                    $icon = cache_vault_icon($newUrl, $entryId);
                    $passwords[$index]['icon_type'] = $icon['icon_type'];
                    $passwords[$index]['icon_path'] = $icon['icon_path'];
                    $passwords[$index]['icon_source'] = $icon['icon_source'];
                    $passwords[$index]['icon_fetched_at'] = $icon['icon_fetched_at'];
                }
            }
            $passwords[$index]['updated_at'] = date('c');
            break;
        }
    }
    if(!$found){header('Location: index.php?status=error&pane=view');exit;}if(!record_action_save_passwords($passwords)){header('Location: index.php?status=error&pane=view');exit;}log_security_event('VAULT_RECORD_UPDATED',get_visitor_ip(),$_SESSION['app_username']??'unknown',['entry_id'=>$entryId]);header('Location: index.php?status=updated&pane=view');exit;
}
if($action==='delete'){
    if(!\SentryIQ\Vault\RecordActionFieldLimits::validEntryId($entryId)){header('Location: index.php?status=error&pane=view');exit;}$found=false;foreach($passwords as $index=>$item){if(($item['id']??'')!==$entryId)continue;$found=true;$icon=(string)($item['icon_path']??'');if($icon!==''&&is_file($icon)&&str_starts_with($icon,SENTRYIQ_DATA_DIR.'/vault_icons/'))@unlink($icon);unset($passwords[$index]);break;}if(!$found||!record_action_save_passwords(array_values($passwords))){header('Location: index.php?status=error&pane=view');exit;}log_security_event('VAULT_RECORD_DELETED',get_visitor_ip(),$_SESSION['app_username']??'unknown',['entry_id'=>$entryId]);header('Location: index.php?status=deleted&pane=view');exit;
}
http_response_code(400);exit('Invalid record action.');