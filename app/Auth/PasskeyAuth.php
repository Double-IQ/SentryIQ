<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
require_once __DIR__ . '/WebAuthnCose.php';
require_once __DIR__ . '/WebAuthnChallenge.php';
require_once __DIR__ . '/PasskeyRegistry.php';
require_once dirname(__DIR__) . '/Security/BoundedLog.php';
sentryiq_security_bootstrap();
header('Content-Type: application/json; charset=utf-8');

const SENTRYIQ_PASSKEY_GCM_NONCE_BYTES = 12;
const SENTRYIQ_PASSKEY_GCM_TAG_BYTES = 16;

function passkey_auth_json(array $payload, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function pk_request_string(array $request, string $key, int $maxBytes): string|false
{
    $value = $request[$key] ?? null;
    if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
    return $value;
}
function pk_b64(string $value): string { return rtrim(strtr(base64_encode($value), '+/', '-_'), '='); }
function pk_unb64(string $value): string|false
{
    if ($value === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) return false;
    $pad = strlen($value) % 4;
    if ($pad) $value .= str_repeat('=', 4 - $pad);
    return base64_decode(strtr($value, '-_', '+/'), true);
}
function pk_origin(): array
{
    $configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
    $config = is_file($configFile) ? require $configFile : [];
    $parts = is_array($config) ? parse_url(trim((string)($config['base_url'] ?? ''))) : false;
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) throw new RuntimeException('SentryIQ HTTPS origin is unavailable.');
    $host = strtolower((string)$parts['host']);
    if (!preg_match('/^[a-z0-9.-]+$/', $host)) throw new RuntimeException('Invalid SentryIQ relying party identifier.');
    $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
    return ['origin' => 'https://' . $host . $port, 'rp_id' => $host];
}
function pk_path(): string
{
    $dataDir = sentryiq_data_dir();
    if ($dataDir === '') throw new RuntimeException('SentryIQ secure data directory is unavailable.');
    return $dataDir . '/passkeys.json';
}
function pk_store(): array
{
    return \SentryIQ\Auth\PasskeyRegistry::readFile(pk_path());
}

function pk_lock_store()
{
    return \SentryIQ\Auth\PasskeyRegistry::acquireLock(pk_path() . '.lock');
}

function pk_save(array $data): void
{
    $data = \SentryIQ\Auth\PasskeyRegistry::validate($data);
    $path = pk_path();
    if (is_link($path) || (file_exists($path) && !is_file($path))) {
        throw new RuntimeException('Passkey registry destination is invalid.');
    }
    $tmp = $path . '.tmp-' . bin2hex(random_bytes(12));
    $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $length = strlen($json);
    if ($length < 1 || $length > \SentryIQ\Auth\PasskeyRegistry::MAX_FILE_BYTES) {
        throw new RuntimeException('Passkey registry exceeds its storage limit.');
    }
    $handle = @fopen($tmp, 'xb');
    if ($handle === false) throw new RuntimeException('Unable to create secure passkey storage.');
    $committed = false;
    try {
        if (!@chmod($tmp, 0600)) throw new RuntimeException('Unable to secure temporary passkey storage permissions.');
        $written = 0;
        while ($written < $length) {
            $count = fwrite($handle, substr($json, $written));
            if (!is_int($count) || $count <= 0) throw new RuntimeException('Unable to write secure passkey storage.');
            $written += $count;
        }
        if (!fflush($handle)) throw new RuntimeException('Unable to flush secure passkey storage.');
        if (function_exists('fsync') && !@fsync($handle)) throw new RuntimeException('Unable to sync secure passkey storage.');
        $opened = fstat($handle);
        if (!is_array($opened) || $opened['size'] !== $length || (($opened['mode'] & 0077) !== 0)) {
            throw new RuntimeException('Temporary passkey registry integrity check failed.');
        }
        fclose($handle);
        $handle = null;
        if (is_link($path) || !@rename($tmp, $path)) throw new RuntimeException('Unable to activate secure passkey storage.');
        $committed = true;
        if (!@chmod($path, 0600)) throw new RuntimeException('Unable to secure active passkey storage permissions.');
        $final = @lstat($path);
        if (!is_array($final) || (($final['mode'] & 0170000) !== 0100000)
            || $final['size'] !== $length || (($final['mode'] & 0077) !== 0)) {
            throw new RuntimeException('Active passkey storage failed integrity checks.');
        }
    } catch (Throwable $exception) {
        if (is_resource($handle)) fclose($handle);
        @unlink($tmp);
        if ($committed) @unlink($path);
        throw $exception;
    }
    if (is_resource($handle)) fclose($handle);
    @unlink($tmp);
}

function pk_require_fresh_auth(): void
{
    if (!isset($_SESSION['master_key']) || !is_string($_SESSION['master_key']) || strlen($_SESSION['master_key']) !== 32) {
        passkey_auth_json(['status'=>'error','message'=>'Authentication required.'], 403);
    }
    try {
        \SentryIQ\Auth\WebAuthnChallenge::assertFreshAuthentication(
            $_SESSION,
            time(),
            SENTRYIQ_FRESH_AUTH_WINDOW
        );
    } catch (Throwable) {
        passkey_auth_json(['status'=>'error','message'=>'Fresh authentication is required. Lock and unlock the vault again.'], 403);
    }
}

function pk_visitor_ip(): string
{
    $ip = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}
function pk_log_security_event(string $eventType, string $ipAddress, ?string $username = null, array $context = []): void
{
    try {
        $dataDir = sentryiq_data_dir();
        if ($dataDir === '') { error_log('SentryIQ security event: ' . substr($eventType, 0, 64)); return; }
        $event = [
            'timestamp' => date('c'),
            'event' => substr($eventType, 0, 64),
            'username' => substr($username ?? (string)($_SESSION['app_username'] ?? 'unknown'), 0, 256),
            'ip' => filter_var($ipAddress, FILTER_VALIDATE_IP) ? $ipAddress : '0.0.0.0',
            'user_agent' => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'), 0, 512),
            'context' => $context,
        ];
        $json = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . PHP_EOL;
        if (strlen($json) > 8192) {
            $event['context'] = ['truncated' => true];
            $json = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . PHP_EOL;
        }
        \SentryIQ\Security\BoundedLog::append($dataDir . '/security_audit.log', $json, 1048576, 2);
    } catch (Throwable $exception) {
        error_log('SentryIQ passkey security event logging failure: ' . $exception->getMessage());
    }
}

function pk_validate_client(string $json, string $type, string $challenge, string $origin): void
{
    try { $data = json_decode($json, true, 16, JSON_THROW_ON_ERROR); } catch (Throwable) { throw new RuntimeException('Invalid WebAuthn client data.'); }
    if (!is_array($data) || ($data['type'] ?? '') !== $type || ($data['origin'] ?? '') !== $origin) throw new RuntimeException('WebAuthn client validation failed.');
    if (!is_string($data['challenge'] ?? null) || !hash_equals($challenge, $data['challenge'])) throw new RuntimeException('WebAuthn challenge validation failed.');
    if (($data['crossOrigin'] ?? false) === true) throw new RuntimeException('Cross-origin WebAuthn is not permitted.');
}
function pk_auth_data(string $data, string $rpId, bool $registration): array
{
    if (strlen($data) < 37 || !hash_equals(hash('sha256', $rpId, true), substr($data, 0, 32))) throw new RuntimeException('WebAuthn relying party validation failed.');
    $flags = ord($data[32]);
    if (($flags & 0x01) === 0 || ($flags & 0x04) === 0) throw new RuntimeException('User verification was not performed.');
    $counter = unpack('N', substr($data, 33, 4))[1];
    if (!$registration) {
        if (($flags & 0x40) !== 0) throw new RuntimeException('Invalid WebAuthn assertion data.');
        return ['flags'=>$flags,'counter'=>(int)$counter];
    }
    if (($flags & 0x40) === 0 || strlen($data) < 55) throw new RuntimeException('Passkey credential data is missing.');
    $length = unpack('n', substr($data, 53, 2))[1];
    if ($length < 16 || strlen($data) <= 55 + $length) throw new RuntimeException('Invalid passkey credential identifier or missing COSE public key.');
    $coseOffset = 55 + $length;
    $coseStart = $coseOffset;
    $coseKey = \SentryIQ\Auth\WebAuthnCose::decodeFirst($data, $coseOffset);
    if (!is_array($coseKey)) throw new RuntimeException('Passkey COSE public key is invalid.');
    return ['flags'=>$flags,'counter'=>(int)$counter,'credential_id'=>substr($data,55,$length),'cose_public_key'=>substr($data,$coseStart,$coseOffset-$coseStart)];
}
function pk_wrap(string $masterKey, string $prf, string $salt, string $credentialId): array
{
    if (strlen($masterKey) !== 32 || strlen($prf) !== 32 || strlen($salt) !== 32) throw new RuntimeException('Invalid passkey key material.');
    $key = hash_hkdf('sha256',$prf,32,'SentryIQ passkey vault key',$salt);
    $nonce = random_bytes(SENTRYIQ_PASSKEY_GCM_NONCE_BYTES); $tag = '';
    $cipher = openssl_encrypt($masterKey,'aes-256-gcm',$key,OPENSSL_RAW_DATA,$nonce,$tag,$credentialId,SENTRYIQ_PASSKEY_GCM_TAG_BYTES);
    if ($cipher === false || strlen($tag) !== SENTRYIQ_PASSKEY_GCM_TAG_BYTES) throw new RuntimeException('Unable to protect the vault key with the passkey.');
    return ['nonce'=>pk_b64($nonce),'tag'=>pk_b64($tag),'ciphertext'=>pk_b64($cipher)];
}
function pk_unwrap(array $wrap, string $prf, string $salt, string $credentialId): string|false
{
    $nonce=pk_unb64((string)($wrap['nonce']??'')); $tag=pk_unb64((string)($wrap['tag']??'')); $cipher=pk_unb64((string)($wrap['ciphertext']??''));
    if ($nonce===false||$tag===false||$cipher===false||strlen($nonce)!==SENTRYIQ_PASSKEY_GCM_NONCE_BYTES||strlen($tag)!==SENTRYIQ_PASSKEY_GCM_TAG_BYTES) return false;
    $key=hash_hkdf('sha256',$prf,32,'SentryIQ passkey vault key',$salt);
    $plain=openssl_decrypt($cipher,'aes-256-gcm',$key,OPENSSL_RAW_DATA,$nonce,$tag,$credentialId);
    return is_string($plain)&&strlen($plain)===32?$plain:false;
}
function pk_request_salt(array $store): string
{
    $salt=pk_unb64((string)($store['prf_salt']??''));
    if ($salt!==false&&strlen($salt)===32) return $salt;
    return random_bytes(32);
}

try {
    $origin=pk_origin(); $store=pk_store(); $action=(string)($_GET['action']??'');
    if ($_SERVER['REQUEST_METHOD']==='GET'&&$action==='register-options') {
        sentryiq_require_auth();
        if (count((array)($store['credentials'] ?? [])) >= \SentryIQ\Auth\PasskeyRegistry::MAX_CREDENTIALS) {
            throw new RuntimeException('The passkey limit has been reached. Remove an unused passkey before adding another.');
        }
        $user=trim((string)($_SESSION['app_username']??''));
        if ($user==='') throw new RuntimeException('Authenticated username is unavailable.');
        pk_require_fresh_auth(); $challenge=random_bytes(32); $challengeEncoded=\SentryIQ\Auth\WebAuthnChallenge::issue($_SESSION,'register',$challenge,time()); $salt=pk_request_salt($store); $_SESSION['pk_register_salt']=pk_b64($salt);
        passkey_auth_json(['status'=>'ok','options'=>['challenge'=>$challengeEncoded,'rp'=>['id'=>$origin['rp_id'],'name'=>'SentryIQ'],'user'=>['id'=>pk_b64(hash('sha256','sentryiq-user|'.$user,true)),'name'=>$user,'displayName'=>'SentryIQ Vault'],'pubKeyCredParams'=>[['type'=>'public-key','alg'=>-7]],'authenticatorSelection'=>['residentKey'=>'required','requireResidentKey'=>true,'userVerification'=>'required'],'timeout'=>60000,'attestation'=>'none','extensions'=>['prf'=>['eval'=>['first'=>pk_b64($salt)]]]]]);
    }
    if ($_SERVER['REQUEST_METHOD']==='GET'&&$action==='login-options') {
        $salt=pk_unb64((string)($store['prf_salt']??'')); if ($salt===false||strlen($salt)!==32||empty($store['credentials'])||!is_array($store['credentials'])) throw new RuntimeException('No passkey is registered.');
        $challenge=random_bytes(32); $challengeEncoded=\SentryIQ\Auth\WebAuthnChallenge::issue($_SESSION,'login',$challenge,time()); passkey_auth_json(['status'=>'ok','options'=>['challenge'=>$challengeEncoded,'rpId'=>$origin['rp_id'],'userVerification'=>'required','timeout'=>60000,'extensions'=>['prf'=>['eval'=>['first'=>pk_b64($salt)]]]]]);
    }
    if ($_SERVER['REQUEST_METHOD']!=='POST') throw new RuntimeException('POST required.');
    $requestBytes = 64 * 1024;
    $contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($contentLength < 0 || $contentLength > $requestBytes) throw new RuntimeException('Passkey request exceeds the size limit.');
    $input = fopen('php://input', 'rb');
    if ($input === false) throw new RuntimeException('Passkey request could not be read.');
    try { $raw = stream_get_contents($input, $requestBytes + 1); }
    finally { fclose($input); }
    if (!is_string($raw) || strlen($raw) > $requestBytes || ($contentLength > 0 && strlen($raw) !== $contentLength)) {
        throw new RuntimeException('Passkey request exceeds the size limit or could not be read safely.');
    }
    $request = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($request)) throw new RuntimeException('Invalid passkey request.');
    $action=pk_request_string($request, 'action', 32); if ($action===false) throw new RuntimeException('Passkey operation name is invalid.');
    // Serialize every passkey-store read/modify/write operation with Gallery's
    // signature-counter updates. Reload only after acquiring the shared lock.
    $passkeyStoreLock = null;
    if (in_array($action, ['register', 'delete', 'login'], true)) {
        $passkeyStoreLock = pk_lock_store();
        $store = pk_store();
    }
    if ($action==='register') {
        pk_require_fresh_auth(); $providedCsrf=pk_request_string($request, 'csrf_token', 128); $providedCsrf=$providedCsrf===false?'':$providedCsrf; $expectedCsrf=(string)($_SESSION['csrf_token']??'');
        if ($expectedCsrf===''||$providedCsrf===''||!hash_equals($expectedCsrf,$providedCsrf)) throw new RuntimeException('Security validation failed.');
        $challenge=\SentryIQ\Auth\WebAuthnChallenge::consume($_SESSION,'register',time()); $salt=pk_unb64((string)($_SESSION['pk_register_salt']??'')); unset($_SESSION['pk_register_salt']); if ($salt===false||strlen($salt)!==32) throw new RuntimeException('Passkey registration session expired.');
        \SentryIQ\Auth\PasskeyRegistry::assertRegistrationSalt(pk_unb64((string)($store['prf_salt'] ?? '')), $salt, !empty($store['credentials']));
        $rawIdInput=pk_request_string($request, 'rawId', 2048); $clientDataInput=pk_request_string($request, 'clientDataJSON', 8192); $authDataInput=pk_request_string($request, 'authenticatorData', 16384); $publicKeyInput=pk_request_string($request, 'publicKey', 8192); $prfInput=pk_request_string($request, 'prf', 128); $rawId=$rawIdInput===false?false:pk_unb64($rawIdInput); $clientData=$clientDataInput===false?false:pk_unb64($clientDataInput); $authData=$authDataInput===false?false:pk_unb64($authDataInput); $publicKey=$publicKeyInput===false?false:pk_unb64($publicKeyInput); $prf=$prfInput===false?false:pk_unb64($prfInput);
        if ($rawId===false||$clientData===false||$authData===false||$publicKey===false||$prf===false||strlen($rawId)<16||strlen($prf)!==32) throw new RuntimeException('Incomplete passkey registration response.');
        pk_validate_client($clientData,'webauthn.create',$challenge,$origin['origin']); $auth=pk_auth_data($authData,$origin['rp_id'],true); if (!hash_equals($rawId,$auth['credential_id'])) throw new RuntimeException('Passkey credential identifier mismatch.');
        $key=@openssl_pkey_get_public($publicKey); if ($key===false) throw new RuntimeException('Invalid passkey public key.'); $details=openssl_pkey_get_details($key); if (!is_array($details)||(int)($details['type']??-1)!==OPENSSL_KEYTYPE_EC||($details['ec']['curve_name']??'')!=='prime256v1') throw new RuntimeException('SentryIQ requires an ES256 passkey.');
        $attestedCoseOffset = 0;
        $attestedCose = \SentryIQ\Auth\WebAuthnCose::decodeFirst($auth['cose_public_key'], $attestedCoseOffset);
        if (!is_array($attestedCose) || $attestedCoseOffset !== strlen($auth['cose_public_key'])) throw new RuntimeException('Passkey attested public key is malformed.');
        $attestedPublicKeyDer = \SentryIQ\Auth\WebAuthnCose::ec2P256SpkiDer($attestedCose);
        $submittedPublicKeyDer = \SentryIQ\Auth\WebAuthnCose::pemToDer($publicKey);
        if (!hash_equals($attestedPublicKeyDer, $submittedPublicKeyDer)) throw new RuntimeException('Submitted passkey public key does not match authenticator attested credential data.');
        $credentialId=pk_b64($rawId); $wrapped=pk_wrap((string)$_SESSION['master_key'],$prf,$salt,$credentialId); $credentials=is_array($store['credentials']??null)?$store['credentials']:[];
        foreach ($credentials as $record) if (is_array($record)&&hash_equals((string)($record['credential_id']??''),$credentialId)) throw new RuntimeException('This passkey is already registered.');
        if (count($credentials) >= 50) throw new RuntimeException('Passkey registry credential limit reached.');
        $credentials[]=['credential_id'=>$credentialId,'public_key'=>pk_b64($publicKey),'username'=>(string)$_SESSION['app_username'],'wrap'=>$wrapped,'sign_count'=>$auth['counter'],'created_at'=>time()];
        pk_save(['version'=>1,'prf_salt'=>pk_b64($salt),'credentials'=>$credentials]); unset($_SESSION['pk_register_challenge'],$_SESSION['pk_register_salt']); pk_log_security_event('PASSKEY_REGISTERED',pk_visitor_ip(),(string)($_SESSION['app_username']??'unknown')); passkey_auth_json(['status'=>'ok']);
    }
    if ($action==='delete') {
        sentryiq_require_auth(); $providedCsrf=(string)($request['csrf_token']??''); $expectedCsrf=(string)($_SESSION['csrf_token']??'');
        if ($expectedCsrf===''||$providedCsrf===''||!hash_equals($expectedCsrf,$providedCsrf)) throw new RuntimeException('Security validation failed.');
        $credentialIdInput=pk_request_string($request, 'credential_id', 2048); $credentialId=$credentialIdInput===false?'':$credentialIdInput; if (pk_unb64($credentialId)===false) throw new RuntimeException('Invalid passkey identifier.');
        $credentials=is_array($store['credentials']??null)?$store['credentials']:[]; if (count($credentials)<=1) throw new RuntimeException('The last passkey cannot be removed. Keep at least one passkey registered, or use password recovery.');
        $removed=false; $remaining=[];
        foreach ($credentials as $record) { if (is_array($record)&&hash_equals((string)($record['credential_id']??''),$credentialId)) { $removed=true; continue; } $remaining[]=$record; }
        if (!$removed) throw new RuntimeException('Passkey not found.');
        if ($dataDir = sentryiq_data_dir()) {
            require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryKeyStore.php';
            require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryRotationLock.php';
            require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryRotationStore.php';
            \SentryIQCloud\Gallery\Storage\GalleryRotationLock::synchronized($dataDir, function () use ($dataDir, $credentialId): void {
                $rotation = (new \SentryIQCloud\Gallery\Storage\GalleryRotationStore($dataDir . '/gallery_rotation.json'))->current();
                if (is_array($rotation) && in_array(($rotation['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                    throw new RuntimeException('A passkey cannot be removed while Gallery key rotation is active or awaiting retirement.');
                }
                (new \SentryIQCloud\Gallery\Storage\GalleryKeyStore($dataDir . '/gallery_keys.json'))->removeCredentialEnvelope($credentialId);
            });
        }
        $store['credentials']=$remaining; pk_save($store); pk_log_security_event('PASSKEY_REMOVED',pk_visitor_ip(),(string)($_SESSION['app_username']??'unknown'),['credential_id'=>$credentialId]); passkey_auth_json(['status'=>'ok']);
    }
    if ($action==='login') {
        $challenge=\SentryIQ\Auth\WebAuthnChallenge::consume($_SESSION,'login',time()); $salt=pk_unb64((string)($store['prf_salt']??'')); if ($challenge===false||strlen($challenge)!==32||$salt===false||strlen($salt)!==32) throw new RuntimeException('Passkey login session expired.');
        $rawIdInput=pk_request_string($request, 'rawId', 2048); $clientDataInput=pk_request_string($request, 'clientDataJSON', 8192); $authDataInput=pk_request_string($request, 'authenticatorData', 16384); $signatureInput=pk_request_string($request, 'signature', 8192); $prfInput=pk_request_string($request, 'prf', 128); $rawId=$rawIdInput===false?false:pk_unb64($rawIdInput); $clientData=$clientDataInput===false?false:pk_unb64($clientDataInput); $authData=$authDataInput===false?false:pk_unb64($authDataInput); $signature=$signatureInput===false?false:pk_unb64($signatureInput); $prf=$prfInput===false?false:pk_unb64($prfInput); if ($rawId===false||$clientData===false||$authData===false||$signature===false||$prf===false||strlen($prf)!==32) throw new RuntimeException('Incomplete passkey authentication response.');
        pk_validate_client($clientData,'webauthn.get',$challenge,$origin['origin']); $auth=pk_auth_data($authData,$origin['rp_id'],false); $id=pk_b64($rawId); $found=null; foreach ((array)($store['credentials']??[]) as $index=>$record) if (is_array($record)&&hash_equals((string)($record['credential_id']??''),$id)) {$found=[$index,$record];break;}
        if ($found===null) throw new RuntimeException('Unknown passkey.'); [$index,$record]=$found; $publicKey=pk_unb64((string)($record['public_key']??'')); if ($publicKey===false) throw new RuntimeException('Stored passkey public key is invalid.'); $key=@openssl_pkey_get_public($publicKey); if ($key===false) throw new RuntimeException('Stored passkey public key is invalid.');
        $clientHash=hash('sha256',$clientData,true); if (openssl_verify($authData.$clientHash,$signature,$key,OPENSSL_ALGO_SHA256)!==1) throw new RuntimeException('Passkey signature verification failed.'); $previous=(int)($record['sign_count']??0); if ($auth['counter']!==0&&$previous!==0&&$auth['counter']<=$previous) throw new RuntimeException('Passkey signature counter validation failed.');
        $masterKey=pk_unwrap((array)($record['wrap']??[]),$prf,$salt,$id); if ($masterKey===false) throw new RuntimeException('Passkey could not unlock the vault.'); $store['credentials'][$index]['sign_count']=max($previous,$auth['counter']); pk_save($store); unset($_SESSION['pk_login_challenge']); sentryiq_mark_authenticated($masterKey,(string)$record['username']); pk_log_security_event('VAULT_LOGIN_PASSKEY',pk_visitor_ip(),(string)$record['username'],['stage'=>'passkey']); passkey_auth_json(['status'=>'ok']);
    }
    throw new RuntimeException('Unknown passkey operation.');
} catch (Throwable $exception) {
    error_log('SentryIQ passkey authentication failure: ' . $exception::class);
    passkey_auth_json(['status'=>'error','message'=>$exception->getMessage()],400);
}
