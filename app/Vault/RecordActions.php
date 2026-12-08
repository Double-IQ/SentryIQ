<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
require_once dirname(__DIR__) . '/Security/BoundedLog.php';
sentryiq_security_bootstrap();
sentryiq_require_auth();
sentryiq_require_csrf();

$configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
$config = is_file($configFile) ? require $configFile : [];
$dataDir = is_array($config) ? rtrim((string)($config['data_dir'] ?? ''), '/') : '';
if ($dataDir === '' || !is_file($dataDir . '/vault_engine.php')) { http_response_code(503); exit('SentryIQ secure runtime is unavailable.'); }
require_once $dataDir . '/vault_engine.php';
require_once $dataDir . '/vault_icon_cache.php';
require_once __DIR__ . '/RecordFieldLimits.php';

function record_action_diagnostic(string $stage, array $details = []): void
{
    $directory=defined('SENTRYIQ_DATA_DIR')?SENTRYIQ_DATA_DIR:''; $logFile=defined('SENTRYIQ_DIAGNOSTIC_LOG')?SENTRYIQ_DIAGNOSTIC_LOG:''; if($directory===''||$logFile===''||!is_dir($directory))return;
    $record=['timestamp'=>date('c'),'stage'=>$stage,'php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI]; foreach($details as $key=>$value)if(is_scalar($value)||$value===null)$record[$key]=$value; $line=json_encode($record,JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE); if(is_string($line)){try{\SentryIQ\Security\BoundedLog::append($logFile,$line.PHP_EOL);}catch(Throwable){}}
}
function record_action_save_passwords(array $records): bool
{
    $masterKey=$_SESSION['master_key']??null; if(!is_string($masterKey)||strlen($masterKey)!==32)return false;
    try{$parts=vault_read_envelope();return vault_write_encrypted_records($records,$masterKey,$parts['kdf']);}catch(Throwable $exception){record_action_diagnostic('RECORD_SAVE_FAILURE',['reason'=>'exception','exception_class'=>$exception::class,'exception_message'=>$exception->getMessage()]);error_log('SentryIQ record save failure: '.$exception::class.': '.$exception->getMessage());return false;}
}
$actionInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'action', 16); $action=$actionInput===false?'':$actionInput; $passwords=load_passwords(); if($passwords===false){sentryiq_lock_vault();http_response_code(503);exit('Vault unavailable.');}
require_once __DIR__ . '/RecordActionNames.php';
$entryIdInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST, 'entry_id', 32); $entryId=$entryIdInput===false?'':trim($entryIdInput);
if($action==='edit'){
    $labelInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'label',200);$usernameInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'username',512);$passwordInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'password',4096);$urlInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'url',2048);$notesInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'notes',10000);$categoryInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'category',50);$folderInput=\SentryIQ\Vault\RecordFieldLimits::boundedString($_POST,'folder',100);$found=false;
    if($entryIdInput===false||$labelInput===false||$usernameInput===false||$passwordInput===false||$urlInput===false||$notesInput===false||$categoryInput===false||$folderInput===false){header('Location: index.php?status=error&pane=view');exit;}
    $label=trim($labelInput);$username=trim($usernameInput);$password=$passwordInput;$rawUrl=trim($urlInput);$notes=trim($notesInput);$category=trim($categoryInput);$folder=trim($folderInput);
    $category = \SentryIQ\Vault\RecordActionNames::category($passwords, $category);
    if ($category === '') { header('Location: index.php?status=error&pane=view'); exit; }
    if ($folder !== '') {
        $folder = \SentryIQ\Vault\RecordActionNames::folder($passwords, $category, $folder);
        if ($folder === '') { header('Location: index.php?status=error&pane=view'); exit; }
    }
    if(\SentryIQ\Vault\RecordFieldLimits::validId($entryId)&&\SentryIQ\Vault\RecordFieldLimits::withinLimits($label,$username,$password,$rawUrl,$notes,$category,$folder)){
        foreach($passwords as $index=>$item){if(($item['id']??'')!==$entryId)continue;$found=true;$oldUrl=(string)($item['url']??'');$urlCandidate=\SentryIQ\Vault\RecordFieldLimits::optionalUrlInput($rawUrl);$newUrl=$urlCandidate===false?false:($urlCandidate===''?'':vault_validate_url($urlCandidate));if($newUrl===false){header('Location: index.php?status=error&pane=view');exit;}$passwords[$index]['label']=$label;$passwords[$index]['category']=$category;$passwords[$index]['folder']=$folder;$passwords[$index]['username']=$username;$passwords[$index]['password']=$password;$passwords[$index]['url']=$newUrl;$passwords[$index]['notes']=$notes;if($newUrl!==$oldUrl){$oldIcon=(string)($item['icon_path']??'');if($oldIcon!==''&&is_file($oldIcon)&&str_starts_with($oldIcon,SENTRYIQ_DATA_DIR.'/vault_icons/'))@unlink($oldIcon);$icon=['icon_type'=>null,'icon_path'=>null,'icon_source'=>null,'icon_fetched_at'=>null];if($newUrl!=='')$icon=cache_vault_icon($newUrl,$entryId);$passwords[$index]['icon_type']=$icon['icon_type'];$passwords[$index]['icon_path']=$icon['icon_path'];$passwords[$index]['icon_source']=$icon['icon_source'];$passwords[$index]['icon_fetched_at']=$icon['icon_fetched_at'];}$passwords[$index]['updated_at']=date('c');break;}
    }
    if(!$found){header('Location: index.php?status=error&pane=view');exit;}if(!record_action_save_passwords($passwords)){header('Location: index.php?status=error&pane=view');exit;}log_security_event('VAULT_RECORD_UPDATED',get_visitor_ip(),$_SESSION['app_username']??'unknown',['entry_id'=>$entryId]);header('Location: index.php?status=updated&pane=view');exit;
}
if($action==='delete'){
    if(!\SentryIQ\Vault\RecordFieldLimits::validId($entryId)){header('Location: index.php?status=error&pane=view');exit;}$found=false;foreach($passwords as $index=>$item){if(($item['id']??'')!==$entryId)continue;$found=true;$icon=(string)($item['icon_path']??'');if($icon!==''&&is_file($icon)&&str_starts_with($icon,SENTRYIQ_DATA_DIR.'/vault_icons/'))@unlink($icon);unset($passwords[$index]);break;}if(!$found||!record_action_save_passwords(array_values($passwords))){header('Location: index.php?status=error&pane=view');exit;}log_security_event('VAULT_RECORD_DELETED',get_visitor_ip(),$_SESSION['app_username']??'unknown',['entry_id'=>$entryId]);header('Location: index.php?status=deleted&pane=view');exit;
}
http_response_code(400);exit('Invalid record action.');