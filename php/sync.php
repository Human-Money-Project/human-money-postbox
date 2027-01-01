<?php
/**
 * Human Money Postbox – Hardened Privacy-Preserving HTTP Sync & Lock v1.2.0 (Multi-Channel + Lock Channel)
 *
 * Requirements: PHP >= 8.1 with ext-sodium and hash('sha3-256'), zero database, zero Composer.
 * Strictly enforces 64-hex lowercase Ed25519 signatures, 1-inode rate limiting,
 * atomic index rebuilds, and isolated Write-Once Lock Channel routing.
 */

if (PHP_VERSION_ID < 80100) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "PHP >= 8.1 is required.\n";
    exit;
}
if (!function_exists('sodium_crypto_sign_verify_detached') || !in_array('sha3-256', hash_algos(), true)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "PHP ext-sodium and sha3-256 hash support are required.\n";
    exit;
}

define('HUMOCO_SYNC_PROTOCOL_VERSION', 1);
define('HUMOCO_SYNC_SERVER_VERSION', '0.5.0');
define('HUMOCO_SYNC_ADMIN_MEMBER_CHANNELS', ['card', 'wot', 'backup', 'post', 'media', 'lock']);
define('HUMOCO_SYNC_INDEX_CHANNELS', ['card', 'card_delta', 'wot']);

define('HUMOCO_POST_INBOX_TTL_SECS', 90 * 86400);
define('HUMOCO_POST_INBOX_MAX_ENTRIES', 128);
define('HUMOCO_POST_INBOX_MAX_TOTAL_BYTES', 4 * 1024 * 1024);
define('HUMOCO_POST_INBOX_MAX_ENTRY_BYTES', 524288);
define('HUMOCO_POST_INBOX_PERSONAL_MAX_ENTRIES', 16);
define('HUMOCO_POST_INBOX_PERSONAL_MAX_BYTES', 2 * 1024 * 1024);
define('HUMOCO_POST_INBOX_OPEN_TOKEN_MAX_ENTRIES', 16);
define('HUMOCO_POST_INBOX_OPEN_TOKEN_PER_IP_MAX_ENTRIES', 8);
define('HUMOCO_POST_INBOX_OPEN_TOKEN_MAX_BYTES', 1048576);
define('HUMOCO_POST_ACL_MAX_TICKET_HASHES', 2000);
define('HUMOCO_POST_ACL_MAX_OPEN_TOKEN_HASHES', 2);
define('HUMOCO_POST_ACL_MAX_BODY_BYTES', 256 * 1024);
define('HUMOCO_POST_ACK_MAX_TAGS', 64);
define('HUMOCO_POST_SLOT_MAGIC', 'HMPOST02');
define('HUMOCO_POST_DB_MAGIC', "HMPOSTDB1\0");
define('HUMOCO_POST_ENTRY_HEADER_BYTES', 76);
define('HUMOCO_POST_BOX_TIERS', [4096, 16384, 65536, 262144, 524202]);
define('HUMOCO_POST_SOURCE_PERSONAL', 0);
define('HUMOCO_POST_SOURCE_OPEN_TOKEN', 1);

// Load configuration
$configFile = __DIR__ . '/config.php';
if (PHP_SAPI === 'cli-server') {
    $envConfig = getenv('HUMOCO_SYNC_CONFIG');
    if ($envConfig !== false && $envConfig !== '') {
        $configFile = $envConfig;
    }
}

function notify_sanitize_header(string $raw): string {
    return trim(str_replace(["\r", "\n", "\0"], '', $raw));
}

function notify_cfg(array $config): array {
    $raw = (isset($config['notifications']) && is_array($config['notifications'])) ? $config['notifications'] : [];
    $to = notify_sanitize_header((string)($raw['admin_email'] ?? ''));
    if ($to !== '' && filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
        $to = '';
    }
    $from = notify_sanitize_header((string)($raw['from_address'] ?? ''));
    if ($from !== '' && filter_var($from, FILTER_VALIDATE_EMAIL) === false) {
        $from = '';
    }
    $lang = strtolower(trim((string)($raw['language'] ?? 'en')));
    if ($lang !== 'de') {
        $lang = 'en';
    }
    return [
        'enabled'              => !empty($raw['enabled']),
        'language'             => $lang,
        'admin_email'          => $to,
        'from_address'         => $from,
        'monthly_report'       => !empty($raw['monthly_report']),
        'alert_cooldown_hours' => max(1, min(720, (int)($raw['alert_cooldown_hours'] ?? 24))),
        'storage_warn_percent' => max(1, min(99, (int)($raw['storage_warn_percent'] ?? 80))),
        'public_base_url'      => trim((string)($config['public_base_url'] ?? 'human-money-postbox')),
    ];
}

function notify_encode_header_utf8(string $s): string {
    $clean = notify_sanitize_header($s);
    if ($clean === '' || preg_match('/[^\x20-\x7E]/', $clean) !== 1) {
        return $clean;
    }
    return '=?UTF-8?B?' . base64_encode($clean) . '?=';
}

function notify_send_mail(array $ncfg, string $subject, string $body, ?string &$errOut = null): bool {
    if (!function_exists('mail')) {
        $errOut = 'PHP mail() function is disabled by this hoster';
        return false;
    }
    $to = notify_sanitize_header((string)$ncfg['admin_email']);
    if ($to === '' || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
        $errOut = 'Invalid or missing notifications.admin_email';
        return false;
    }
    $cleanSubj = notify_encode_header_utf8($subject);
    $headers = "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n";
    if (!empty($ncfg['from_address'])) {
        $cleanFrom = notify_sanitize_header((string)$ncfg['from_address']);
        if ($cleanFrom !== '' && filter_var($cleanFrom, FILTER_VALIDATE_EMAIL) !== false) {
            $headers .= "From: {$cleanFrom}\r\n";
        }
    }
    $ok = @mail($to, $cleanSubj, $body, $headers);
    if (!$ok) {
        $errOut = 'PHP mail() returned false';
    }
    return $ok;
}

function notify_fmt_bytes(int $b): string {
    if ($b >= 1073741824) return sprintf('%.2f GiB', $b / 1073741824);
    if ($b >= 1048576) return sprintf('%.2f MiB', $b / 1048576);
    if ($b >= 1024) return sprintf('%.1f KiB', $b / 1024);
    return $b . ' B';
}

function notify_build_report(array $ncfg, array $status, string $period, int $now): array {
    $isDe = ($ncfg['language'] === 'de');
    $base = $ncfg['public_base_url'];
    $used = (int)($status['used_bytes'] ?? 0);
    $max = (int)($status['max_bytes'] ?? 0);
    $pct = $max > 0 ? (int)floor(($used * 100) / $max) : 0;
    $date = gmdate('Y-m-d', $now) . ' UTC';
    $chCounts = (array)($status['channel_counts'] ?? []);
    $chBytes = (array)($status['channel_bytes'] ?? []);
    $chLines = '';
    foreach ($chCounts as $ch => $cnt) {
        $b = (int)($chBytes[$ch] ?? 0);
        $chLines .= "  - {$ch}: {$cnt} (" . notify_fmt_bytes($b) . ")\n";
    }
    if ($chLines === '') {
        $chLines = "  - (none)\n";
    }
    $lInodes = (int)($status['lock_used_inodes'] ?? 0);
    $lMaxInodes = (int)($status['lock_max_inodes'] ?? 0);
    $lBuckets = (int)($status['lock_used_buckets'] ?? 0);
    $lMaxBuckets = (int)($status['lock_max_buckets'] ?? 0);
    $lFrozen = (int)($status['lock_frozen_buckets'] ?? 0);
    $stVal = $status['lock_selftest_passed'] ?? null;
    $stTxt = $stVal === true ? 'PASS' : ($stVal === false ? 'FAIL' : '-');

    if ($isDe) {
        $subj = "[Bericht {$period}] Human Money Postbox — Statusübersicht";
        $body = "{$base}\nDatum: {$date}\nZeitraum: {$period}\n\n"
            . "Speicher: " . notify_fmt_bytes($used) . " / " . notify_fmt_bytes($max) . " ({$pct}%)\n"
            . "Kanäle:\n{$chLines}\n"
            . "Sync-Locks:\n"
            . "  - Buckets: {$lBuckets} / {$lMaxBuckets}\n"
            . "  - Inodes: {$lInodes} / {$lMaxInodes}\n"
            . "  - Eingefroren (Self-Freeze): {$lFrozen}\n"
            . "  - Selftest: {$stTxt}\n\n"
            . "Alle Angaben sind strikt Zero-Knowledge (keine Inhalte, Beträge, Nutzer-E-Mails oder IPs).\n";
    } else {
        $subj = "[Report {$period}] Human Money Postbox — Status Summary";
        $body = "{$base}\nDate: {$date}\nPeriod: {$period}\n\n"
            . "Storage: " . notify_fmt_bytes($used) . " / " . notify_fmt_bytes($max) . " ({$pct}%)\n"
            . "Channels:\n{$chLines}\n"
            . "Sync Locks:\n"
            . "  - Buckets: {$lBuckets} / {$lMaxBuckets}\n"
            . "  - Inodes: {$lInodes} / {$lMaxInodes}\n"
            . "  - Self-frozen: {$lFrozen}\n"
            . "  - Selftest: {$stTxt}\n\n"
            . "All metrics are strictly zero-knowledge (no contents, amounts, user emails, or IPs).\n";
    }
    return [$subj, $body];
}

function notify_collect_pending(array $ncfg, array $status, array &$notifyState, int $now): array {
    $pending = [];
    if (!$ncfg['enabled'] || $ncfg['admin_email'] === '') {
        return $pending;
    }
    $isDe = ($ncfg['language'] === 'de');
    $base = $ncfg['public_base_url'];
    $cooldownSecs = $ncfg['alert_cooldown_hours'] * 3600;
    $warnPct = $ncfg['storage_warn_percent'];
    if (!isset($notifyState['alerts']) || !is_array($notifyState['alerts'])) {
        $notifyState['alerts'] = [];
    }
    $maybePush = static function (string $key, string $subj, string $body) use (&$notifyState, &$pending, $now, $cooldownSecs): void {
        $last = isset($notifyState['alerts'][$key]) ? (int)$notifyState['alerts'][$key] : 0;
        if ($last === 0 || ($now - $last) >= $cooldownSecs) {
            $notifyState['alerts'][$key] = $now;
            $pending[] = [$subj, $body];
        }
    };

    $frozen = (int)($status['lock_frozen_buckets'] ?? 0);
    if ($frozen > 0) {
        // Dedup against lock_handler.php's shutdown Self-Freeze alert timestamp.
        $lockAlertTs = 0;
        if (!empty($ncfg['data_dir'])) {
            $af = $ncfg['data_dir'] . '/.locks_meta/.alert_state.json';
            if (is_file($af)) {
                $ad = @json_decode((string)@file_get_contents($af), true);
                if (is_array($ad) && isset($ad['lock_self_frozen'])) {
                    $lockAlertTs = (int)$ad['lock_self_frozen'];
                }
            }
        }
        $prevSelf = isset($notifyState['alerts']['lock_self_frozen']) ? (int)$notifyState['alerts']['lock_self_frozen'] : 0;
        if ($lockAlertTs > $prevSelf) {
            $notifyState['alerts']['lock_self_frozen'] = $lockAlertTs;
        }
        $maybePush(
            'lock_self_frozen',
            $isDe ? "[KRITISCH] Postbox — {$frozen} Lock-Bucket(s) eingefroren" : "[CRITICAL] Postbox — {$frozen} lock bucket(s) self-frozen",
            $isDe ? "Auf {$base} wurden {$frozen} Lock-Bucket(s) wegen eines Rollbacks eingefroren.\n" : "On {$base}, {$frozen} lock bucket(s) are self-frozen due to a rollback.\n"
        );
    }
    if (($status['lock_selftest_passed'] ?? null) === false) {
        $maybePush(
            'lock_selftest_failed',
            $isDe ? '[KRITISCH] Postbox — Lock-Selftest fehlgeschlagen' : '[CRITICAL] Postbox — lock selftest failed',
            $isDe ? "Der letzte Lock-Selftest auf {$base} ist fehlgeschlagen.\n" : "The latest lock selftest on {$base} failed.\n"
        );
    }
    $used = (int)($status['used_bytes'] ?? 0);
    $max = (int)($status['max_bytes'] ?? 0);
    if ($max > 0) {
        $pct = (int)floor(($used * 100) / $max);
        if ($pct >= $warnPct) {
            $maybePush(
                'storage_high',
                $isDe ? "[WARNUNG] Postbox — Speicher zu {$pct}% belegt" : "[WARNING] Postbox — storage {$pct}% full",
                $isDe
                    ? "Speicher auf {$base}: " . notify_fmt_bytes($used) . " / " . notify_fmt_bytes($max) . " ({$pct}%, Grenze {$warnPct}%).\n"
                    : "Storage on {$base}: " . notify_fmt_bytes($used) . " / " . notify_fmt_bytes($max) . " ({$pct}%, threshold {$warnPct}%).\n"
            );
        }
    }
    $lUsed = (int)($status['lock_used_inodes'] ?? 0);
    $lMax = (int)($status['lock_max_inodes'] ?? 0);
    if ($lMax > 0) {
        $lPct = (int)floor(($lUsed * 100) / $lMax);
        if ($lPct >= $warnPct) {
            $maybePush(
                'lock_inodes_high',
                $isDe ? "[WARNUNG] Postbox — Lock-Inodes zu {$lPct}% belegt" : "[WARNING] Postbox — lock inodes {$lPct}% full",
                $isDe
                    ? "Lock-Inodes auf {$base}: {$lUsed} / {$lMax} ({$lPct}%, Grenze {$warnPct}%).\n"
                    : "Lock inodes on {$base}: {$lUsed} / {$lMax} ({$lPct}%, threshold {$warnPct}%).\n"
            );
        }
    }
    if ($ncfg['monthly_report']) {
        $curMonth = gmdate('Y-m', $now);
        if (!isset($notifyState['last_report_month']) || !is_string($notifyState['last_report_month']) || $notifyState['last_report_month'] === '') {
            // Initialize baseline month on first run (no empty day-1 report).
            $notifyState['last_report_month'] = $curMonth;
        } elseif ($notifyState['last_report_month'] !== $curMonth) {
            $notifyState['last_report_month'] = $curMonth;
            $pending[] = notify_build_report($ncfg, $status, $curMonth, $now);
        }
    }
    return $pending;
}

function notify_maybe_schedule_shutdown(array $config, string $dataDir, array $channels, array &$state, int $maxTotalBytes, int $softLimitBytes, int $maxMembers, int $maxUserBytesLimit, int $now): bool {
    $ncfg = notify_cfg($config);
    $ncfg['data_dir'] = $dataDir;
    if (!$ncfg['enabled'] || $ncfg['admin_email'] === '') {
        return false;
    }
    if (!isset($state['notify_state']) || !is_array($state['notify_state'])) {
        $state['notify_state'] = [];
    }
    $lastCheck = isset($state['notify_state']['last_check_at']) ? (int)$state['notify_state']['last_check_at'] : 0;
    if ($lastCheck !== 0 && ($now - $lastCheck) < 3600) {
        return false;
    }
    $state['notify_state']['last_check_at'] = $now;
    $status = build_admin_status_payload($dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $config);
    $pending = notify_collect_pending($ncfg, $status, $state['notify_state'], $now);
    if (!empty($pending)) {
        register_shutdown_function(static function () use ($ncfg, $pending): void {
            if (function_exists('fastcgi_finish_request')) @fastcgi_finish_request();
            foreach ($pending as [$subj, $body]) {
                $err = null;
                notify_send_mail($ncfg, $subj, $body, $err);
            }
        });
    }
    return true;
}

// CLI-only helper: `php sync.php --test-mail [--config /path/config.php]`
// Guarded strictly by PHP_SAPI === 'cli' so cli-server/FPM/Apache never hit this branch.
if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    $cliOpts = getopt('', ['test-mail', 'config:']);
    if (isset($cliOpts['test-mail'])) {
        $cliCfgFile = isset($cliOpts['config']) && is_string($cliOpts['config']) && $cliOpts['config'] !== ''
            ? $cliOpts['config']
            : $configFile;
        if (!is_file($cliCfgFile)) {
            fwrite(STDERR, "Config file not found: {$cliCfgFile}\n");
            exit(1);
        }
        $cliCfg = require $cliCfgFile;
        if (!is_array($cliCfg)) {
            fwrite(STDERR, "Invalid configuration format.\n");
            exit(1);
        }
        $err = null;
        $ncfg = notify_cfg($cliCfg);
        if (!$ncfg['enabled']) {
            fwrite(STDERR, "Notifications are disabled (set notifications.enabled = true in config.php).\n");
            exit(1);
        }
        if ($ncfg['admin_email'] === '') {
            fwrite(STDERR, "Invalid or missing notifications.admin_email in config.php.\n");
            exit(1);
        }
        $isDe = ($ncfg['language'] === 'de');
        $subj = $isDe
            ? '[TEST] Human Money Postbox — E-Mail-Test erfolgreich'
            : '[TEST] Human Money Postbox — email test succeeded';
        $baseUrl = trim((string)($cliCfg['public_base_url'] ?? 'human-money-postbox'));
        $body = $isDe
            ? "Dies ist eine Test-Benachrichtigung von {$baseUrl} (PHP mail()).\nDatum: " . gmdate('Y-m-d H:i:s') . " UTC\n"
            : "This is a test notification from {$baseUrl} (PHP mail()).\nDate: " . gmdate('Y-m-d H:i:s') . " UTC\n";
        if (notify_send_mail($ncfg, $subj, $body, $err)) {
            echo "OK: test email handed off to PHP mail() for {$ncfg['admin_email']}\n";
            exit(0);
        }
        fwrite(STDERR, "ERROR: " . ($err ?? 'mail() failed') . "\n");
        exit(1);
    }
}

if (!is_file($configFile)) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Human Money Postbox is not configured yet: copy config.example.php to config.php and configure admin_pubkey and data_dir.\n";
    exit;
}

$config = require $configFile;
if (!is_array($config)) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Invalid configuration format.\n";
    exit;
}

$cfgAdminPub = (isset($config['admin_pubkey']) && is_string($config['admin_pubkey'])) ? strtolower(trim($config['admin_pubkey'])) : '';
if (preg_match('/\A[0-9a-f]{64}\z/', $cfgAdminPub) !== 1 || $cfgAdminPub === str_repeat('0', 64)) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Human Money Postbox configuration invalid: set a non-zero 64-hex admin_pubkey in config.php.\n";
    exit;
}

$disableRateLimit = !empty($config['disable_rate_limit'])
    || getenv('HUMOCO_DISABLE_RATE_LIMIT') === '1'
    || (isset($_SERVER['HUMOCO_DISABLE_RATE_LIMIT']) && $_SERVER['HUMOCO_DISABLE_RATE_LIMIT'] === '1');

$channels = isset($config['channels']) && is_array($config['channels']) ? $config['channels'] : [];
if (isset($channels['card']) && is_array($channels['card']) && !isset($channels['card_delta'])) {
    $channels['card_delta'] = [
        'max_bytes' => min(131072, (int)($channels['card']['max_bytes'] ?? 131072)),
        'ttl_days'  => isset($channels['card']['ttl_days']) ? (int)$channels['card']['ttl_days'] : 30,
    ];
}
if (isset($channels['backup']) && is_array($channels['backup']) && !isset($channels['backup_delta'])) {
    $channels['backup_delta'] = [
        'max_bytes' => min(1048576, (int)($channels['backup']['max_bytes'] ?? 1048576)),
        'ttl_days'  => isset($channels['backup']['ttl_days']) ? (int)$channels['backup']['ttl_days'] : 180,
    ];
}
if (!empty($channels) && !isset($channels['seal'])) {
    $channels['seal'] = [
        'max_bytes' => 16384,
        'ttl_days'  => 365,
    ];
}
$maxTotalStorageMb = isset($config['max_total_storage_mb']) ? (int)$config['max_total_storage_mb'] : 2048;
$maxTotalBytes = isset($config['max_total_bytes']) ? (int)$config['max_total_bytes'] : ($maxTotalStorageMb * 1024 * 1024);
$softWarningPct = isset($config['soft_warning_percent']) ? max(1, min(100, (int)$config['soft_warning_percent'])) : 80;
$softLimitBytes = (int)floor($maxTotalBytes * ($softWarningPct / 100.0));

// Resolve data directory
$dataDirSetting = isset($config['data_dir']) && is_string($config['data_dir']) ? $config['data_dir'] : 'data';
$trimmedDataDir = trim($dataDirSetting, "/\\");
if ($dataDirSetting === ''
    || strpos($dataDirSetting, "\0") !== false
    || strpos($dataDirSetting, '..') !== false
    || $trimmedDataDir === ''
    || $trimmedDataDir === '.'
    || $trimmedDataDir === 'sync'
) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Invalid data directory path.\n";
    exit;
}

if ($dataDirSetting !== '' && ($dataDirSetting[0] === '/' || $dataDirSetting[0] === '\\' || (strlen($dataDirSetting) > 2 && $dataDirSetting[1] === ':'))) {
    $dataDir = $dataDirSetting;
} else {
    $dataDir = dirname($configFile) . DIRECTORY_SEPARATOR . $dataDirSetting;
}

if (!is_dir($dataDir)) {
    if (!mkdir($dataDir, 0755, true) && !is_dir($dataDir)) {
        http_response_code(500);
        header('Content-Type: text/plain; charset=utf-8');
        echo "Failed to create data directory.\n";
        exit;
    }
}

function sync_atomic_write(string $path, string $bytes, int $mode = 0644): bool {
    $dir = dirname($path);
    if (!is_dir($dir) && !mkdir($dir, 0755, true) && !is_dir($dir)) {
        return false;
    }
    $tmp = $dir . DIRECTORY_SEPARATOR . '.tmp.' . basename($path) . '.' . getmypid() . '.' . bin2hex(random_bytes(4));
    $fp = @fopen($tmp, 'xb');
    if ($fp === false) {
        return false;
    }
    $written = fwrite($fp, $bytes);
    $ok = ($written === strlen($bytes)) && fflush($fp) && fsync($fp);
    fclose($fp);
    if ($ok) {
        @chmod($tmp, $mode);
    }
    if (!$ok || !@rename($tmp, $path)) {
        @unlink($tmp);
        return false;
    }
    return true;
}

$dataHtaccess = $dataDir . DIRECTORY_SEPARATOR . '.htaccess';
$existingHtaccess = file_exists($dataHtaccess) ? @file_get_contents($dataHtaccess) : false;
if (!file_exists($dataHtaccess) || !is_string($existingHtaccess) || !str_contains($existingHtaccess, 'post_acl')) {
    $htaccessContent = "# Disable PHP execution and script handlers in data directory\n"
        . "Options -Indexes\n\n"
        . "<IfModule mod_php7.c>\n"
        . "    php_flag engine off\n"
        . "</IfModule>\n"
        . "<IfModule mod_php.c>\n"
        . "    php_flag engine off\n"
        . "</IfModule>\n\n"
        . "<IfModule mod_mime.c>\n"
        . "    RemoveHandler .php .phtml .php3 .php4 .php5 .php7 .phps .cgi .pl .py\n"
        . "    RemoveType .php .phtml .php3 .php4 .php5 .php7 .phps .cgi .pl .py\n"
        . "    AddType application/octet-stream .bin .lock\n"
        . "    AddType application/json .json\n"
        . "</IfModule>\n\n"
        . "# Deny direct access to lock, mailbox, and temporary files\n"
        . "<FilesMatch \"^(\\..*|.*\\.tmp.*|.*\\.lockdir.*|.*\\.post_acl\\.php|.*\\.post\\.lock|.*\\.post\\.bin)\">\n"
        . "    <IfModule mod_authz_core.c>\n"
        . "        Require all denied\n"
        . "    </IfModule>\n"
        . "<IfModule !mod_authz_core.c>\n"
        . "        Order allow,deny\n"
        . "        Deny from all\n"
        . "    </IfModule>\n"
        . "</FilesMatch>\n";
    @sync_atomic_write($dataHtaccess, $htaccessContent);
}

// Dispatch Lock Channel & static cli-server routes strictly BEFORE global .lock acquisition (§6.9)
require_once __DIR__ . '/lock_handler.php';
lock_maybe_handle_request($config, $configFile, $dataDir, $dataDirSetting, $disableRateLimit);

// Read bounded request body strictly BEFORE global .lock acquisition to prevent slowloris lock starvation
$preReadMethod = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
$preReadLimit = null;
if ($preReadMethod === 'POST' && isset($_GET['post_deposit'])) {
    $preReadLimit = HUMOCO_POST_INBOX_MAX_ENTRY_BYTES;
} elseif ($preReadMethod === 'POST' && isset($_GET['post_ack'])) {
    $preReadLimit = 16 * 1024;
} elseif ($preReadMethod === 'POST' && isset($_GET['admin_test_mail'])) {
    $preReadLimit = 4096;
} elseif ($preReadMethod === 'PUT' && isset($_GET['members'])) {
    $preReadLimit = 8 * 1024 * 1024;
} elseif ($preReadMethod === 'PUT' && isset($_GET['revoke'])) {
    $preReadLimit = 64 * 1024;
} elseif ($preReadMethod === 'PUT' && isset($_GET['admin_config'])) {
    $preReadLimit = 16 * 1024;
} elseif ($preReadMethod === 'PUT' && isset($_GET['post_acl'])) {
    $preReadLimit = HUMOCO_POST_ACL_MAX_BODY_BYTES;
} elseif ($preReadMethod === 'PUT') {
    $maxChBytes = 0;
    foreach ($channels as $chInfo) {
        if (is_array($chInfo) && isset($chInfo['max_bytes'])) {
            $maxChBytes = max($maxChBytes, (int)$chInfo['max_bytes']);
        }
    }
    $preReadLimit = max($maxChBytes, 8 * 1024 * 1024);
} elseif ($preReadMethod === 'GET' && isset($_GET['post_inbox'])) {
    $preReadLimit = 16;
}
$syncPreReadBody = null;
$syncPreReadOverflow = false;
if ($preReadLimit !== null) {
    if (isset($_SERVER['CONTENT_LENGTH'])) {
        $clRaw = trim((string)$_SERVER['CONTENT_LENGTH']);
        if (preg_match('/\A[0-9]+\z/', $clRaw) === 1 && (int)$clRaw > $preReadLimit) {
            $syncPreReadOverflow = true;
        }
    }
    if (!$syncPreReadOverflow) {
        $inFp = fopen('php://input', 'rb');
        if ($inFp === false) {
            http_response_code(500);
            header('Content-Type: text/plain; charset=utf-8');
            echo "Internal Server Error\n";
            exit;
        }
        $buf = '';
        $readLen = 0;
        while (!feof($inFp)) {
            $chunk = fread($inFp, 8192);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $readLen += strlen($chunk);
            if ($readLen > $preReadLimit) {
                $syncPreReadOverflow = true;
                break;
            }
            $buf .= $chunk;
        }
        fclose($inFp);
        if (!$syncPreReadOverflow) {
            $syncPreReadBody = $buf;
        }
    }
}

// Global flock on .lock in script directory across all standard channel requests
$lockFile = dirname($configFile) . DIRECTORY_SEPARATOR . '.lock';
$lockFp = fopen($lockFile, 'c+');
if ($lockFp === false) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Failed to open lock file.\n";
    exit;
}
if (!flock($lockFp, LOCK_EX)) {
    fclose($lockFp);
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Failed to acquire lock.\n";
    exit;
}

// Response helper
function sync_respond($statusCode, $lockFp, $message = null, array $headers = []) {
    if ($lockFp !== null && is_resource($lockFp)) {
        flock($lockFp, LOCK_UN);
        fclose($lockFp);
    }
    http_response_code($statusCode);
    foreach ($headers as $k => $v) {
        header($k . ': ' . $v);
    }
    if ($message !== null && $message !== '') {
        if (!isset($headers['Content-Type'])) {
            header('Content-Type: text/plain; charset=utf-8');
        }
        echo $message . "\n";
    }
    exit;
}

// Verify Ed25519 detached signature
function verify_ed25519_detached($sigHex, $message, $pubkeyHex) {
    if (strlen($sigHex) !== 128 || !ctype_xdigit($sigHex)) {
        return false;
    }
    if (strlen($pubkeyHex) !== 64 || !ctype_xdigit($pubkeyHex)) {
        return false;
    }
    $sigBytes = hex2bin(strtolower($sigHex));
    $pkBytes = hex2bin(strtolower($pubkeyHex));
    if ($sigBytes === false || $pkBytes === false) {
        return false;
    }
    try {
        return sodium_crypto_sign_verify_detached($sigBytes, $message, $pkBytes);
    } catch (\Throwable $e) {
        return false;
    }
}

function sync_is_int_timestamp($raw): bool {
    return is_string($raw) && preg_match('/\A-?[0-9]{1,19}\z/', $raw) === 1;
}

function sync_read_bounded_body(int $maxBytes, $lockFp, array $commonHeaders, string $tooLargeMsg = 'Payload Too Large'): string {
    global $syncPreReadBody, $syncPreReadOverflow;
    if ($syncPreReadOverflow) {
        sync_respond(413, $lockFp, $tooLargeMsg, $commonHeaders);
    }
    if (is_string($syncPreReadBody)) {
        if (strlen($syncPreReadBody) > $maxBytes) {
            sync_respond(413, $lockFp, $tooLargeMsg, $commonHeaders);
        }
        return $syncPreReadBody;
    }
    if (isset($_SERVER['CONTENT_LENGTH'])) {
        $clRaw = trim((string)$_SERVER['CONTENT_LENGTH']);
        if (preg_match('/\A[0-9]+\z/', $clRaw) === 1 && (int)$clRaw > $maxBytes) {
            sync_respond(413, $lockFp, $tooLargeMsg, $commonHeaders);
        }
    }
    $inputFp = fopen('php://input', 'rb');
    if ($inputFp === false) {
        sync_respond(500, $lockFp, 'Internal Server Error', $commonHeaders);
    }
    $rawBody = '';
    $bytesRead = 0;
    while (!feof($inputFp)) {
        $chunk = fread($inputFp, 8192);
        if ($chunk === false || $chunk === '') {
            break;
        }
        $bytesRead += strlen($chunk);
        if ($bytesRead > $maxBytes) {
            fclose($inputFp);
            sync_respond(413, $lockFp, $tooLargeMsg, $commonHeaders);
        }
        $rawBody .= $chunk;
    }
    fclose($inputFp);
    return $rawBody;
}

function sync_normalize_etag_token(string $raw): string {
    $t = trim($raw);
    if (str_starts_with($t, 'W/')) {
        $t = substr($t, 2);
    }
    return trim($t, "\" \t\n\r\0\x0B");
}

function sync_channel_companion(string $channel): ?array {
    if ($channel === 'backup') {
        return ['channel' => 'backup_delta', 'delete_on_commit' => true];
    }
    if ($channel === 'backup_delta') {
        return ['channel' => 'backup', 'delete_on_commit' => false];
    }
    return null;
}

function sync_parse_companion_precondition(string $raw, $lockFp, array $commonHeaders): array {
    $trimmed = trim($raw);
    if ($trimmed === '' || str_starts_with($trimmed, 'W/') || str_starts_with($trimmed, 'w/')) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid X-If-Companion-Match header', $commonHeaders);
    }
    if (str_starts_with($trimmed, '"') || str_ends_with($trimmed, '"')) {
        if (!(str_starts_with($trimmed, '"') && str_ends_with($trimmed, '"') && strlen($trimmed) >= 2)) {
            sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid X-If-Companion-Match header', $commonHeaders);
        }
        $inner = substr($trimmed, 1, -1);
    } else {
        $inner = $trimmed;
    }
    if ($inner === '' || strpos($inner, '"') !== false || strpos($inner, ',') !== false || $inner === '*') {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid X-If-Companion-Match header', $commonHeaders);
    }
    if ($inner === 'none') {
        return ['kind' => 'none', 'etag' => null];
    }
    if (preg_match('/\A[0-9a-fA-F]{64}\z/', $inner) === 1) {
        return ['kind' => 'etag', 'etag' => strtolower($inner)];
    }
    sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid X-If-Companion-Match header', $commonHeaders);
}

function sync_check_companion_precondition(?array $companionPrecond, ?string $companionEtag, $lockFp, string $stateFile, array &$state, array $commonHeaders): void {
    if ($companionPrecond === null) {
        return;
    }
    $ok = false;
    if ($companionPrecond['kind'] === 'none') {
        $ok = ($companionEtag === null);
    } elseif ($companionPrecond['kind'] === 'etag') {
        $ok = ($companionEtag !== null && hash_equals($companionEtag, $companionPrecond['etag']));
    }
    if (!$ok) {
        $hdrVal = ($companionEtag !== null) ? '"' . $companionEtag . '"' : '""';
        $payload = json_encode([
            'error'          => 'Precondition failed (companion ETag mismatch)',
            'companion_etag' => $companionEtag,
        ], JSON_UNESCAPED_SLASHES);
        sync_save_and_respond(412, $lockFp, $stateFile, $state, $payload, array_merge($commonHeaders, [
            'Content-Type'     => 'application/json; charset=utf-8',
            'X-Companion-ETag' => $hdrVal,
        ]));
    }
}

function sync_check_put_preconditions(?string $currentEtag, $lockFp, string $stateFile, array &$state, array $commonHeaders): void {
    if (isset($_SERVER['HTTP_IF_NONE_MATCH'])) {
        $rawInm = (string)$_SERVER['HTTP_IF_NONE_MATCH'];
        $matched = false;
        foreach (explode(',', $rawInm) as $part) {
            $cand = trim($part);
            if ($cand === '') {
                continue;
            }
            if ($cand === '*') {
                $matched = ($currentEtag !== null);
                break;
            }
            $norm = sync_normalize_etag_token($cand);
            if ($currentEtag !== null && $norm !== '' && hash_equals($currentEtag, $norm)) {
                $matched = true;
                break;
            }
        }
        if ($matched) {
            sync_save_and_respond(412, $lockFp, $stateFile, $state, 'Precondition Failed', array_merge($commonHeaders, [
                'ETag' => '"' . $currentEtag . '"',
            ]));
        }
    }

    if (isset($_SERVER['HTTP_IF_MATCH'])) {
        $ifMatch = sync_normalize_etag_token((string)$_SERVER['HTTP_IF_MATCH']);
        if ($ifMatch === 'none' || $ifMatch === '') {
            if ($currentEtag !== null) {
                sync_save_and_respond(412, $lockFp, $stateFile, $state, 'Precondition Failed', array_merge($commonHeaders, [
                    'ETag' => '"' . $currentEtag . '"',
                ]));
            }
        } else {
            if ($currentEtag === null || !hash_equals($currentEtag, $ifMatch)) {
                $etagHeaderVal = ($currentEtag !== null) ? '"' . $currentEtag . '"' : '""';
                sync_save_and_respond(412, $lockFp, $stateFile, $state, 'Precondition Failed', array_merge($commonHeaders, [
                    'ETag' => $etagHeaderVal,
                ]));
            }
        }
    }
}

function contains_control_chars($str) {
    return preg_match('/[\x00-\x1f\x7f]/', (string)$str) === 1;
}

function is_sync_url_valid($url) {
    if (!is_string($url) || $url === '' || strlen($url) > 2048) {
        return false;
    }
    if (preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
        return false;
    }
    if (str_starts_with($url, 'https://')) {
        $isHttps = true;
        $rest = substr($url, 8);
    } elseif (str_starts_with($url, 'http://')) {
        $isHttps = false;
        $rest = substr($url, 7);
    } else {
        return false;
    }

    $authority = substr($rest, 0, strcspn($rest, '/?#'));
    if ($authority === '' || strpos($authority, '@') !== false) {
        return false;
    }

    $portPart = null;
    if ($authority[0] === '[') {
        $end = strpos($authority, ']');
        if ($end === false || $end <= 1) {
            return false;
        }
        $host = substr($authority, 0, $end + 1);
        $tail = substr($authority, $end + 1);
        if ($tail !== '') {
            if ($tail[0] !== ':') {
                return false;
            }
            $portPart = substr($tail, 1);
        }
    } else {
        $colon = strpos($authority, ':');
        if ($colon !== false) {
            $host = substr($authority, 0, $colon);
            $portPart = substr($authority, $colon + 1);
        } else {
            $host = $authority;
        }
    }

    if ($host === '') {
        return false;
    }
    if ($portPart !== null) {
        if ($portPart === '' || strlen($portPart) > 5 || !ctype_digit($portPart) || (int)$portPart > 65535) {
            return false;
        }
    }

    if ($isHttps) {
        return true;
    }
    return in_array(strtolower($host), ['127.0.0.1', 'localhost', '[::1]'], true);
}

function build_revocation_canonical_message(array $notice) {
    $dropPub = isset($notice['drop_pub']) ? strtolower((string)$notice['drop_pub']) : '';
    $writeUrl = isset($notice['write_url']) ? (string)$notice['write_url'] : '';
    $issuedAt = isset($notice['issued_at']) ? (string)(int)$notice['issued_at'] : '0';
    $effectiveAt = isset($notice['effective_at']) ? (string)(int)$notice['effective_at'] : '0';
    $rep = isset($notice['replacement']) && is_array($notice['replacement']) ? $notice['replacement'] : null;
    $repWrite = ($rep !== null && isset($rep['write_url'])) ? (string)$rep['write_url'] : '';
    $repRead = ($rep !== null && isset($rep['read_url'])) ? (string)$rep['read_url'] : '';
    $repPub = ($rep !== null && isset($rep['drop_pub'])) ? strtolower((string)$rep['drop_pub']) : '';
    $reason = isset($notice['reason']) && $notice['reason'] !== null ? (string)$notice['reason'] : '';

    return "HUMOCO-DROP-REVOKE-V1\n"
        . $dropPub . "\n"
        . $writeUrl . "\n"
        . $issuedAt . "\n"
        . $effectiveAt . "\n"
        . $repWrite . "\n"
        . $repRead . "\n"
        . $repPub . "\n"
        . $reason;
}

function respond_if_revoked(array $state, $now, $lockFp, array $commonHeaders, $isHead = false) {
    if (!isset($state['revocation']) || !is_array($state['revocation'])) {
        return;
    }
    $effectiveAt = isset($state['revocation']['effective_at']) ? (int)$state['revocation']['effective_at'] : 0;
    if ($effectiveAt > (int)$now) {
        return;
    }
    $body = $isHead ? null : json_encode([
        'error'      => 'This sync service has been revoked',
        'revocation' => $state['revocation'],
    ], JSON_UNESCAPED_SLASHES);
    $headers = $isHead
        ? $commonHeaders
        : array_merge($commonHeaders, ['Content-Type' => 'application/json; charset=utf-8']);
    sync_respond(410, $lockFp, $body, $headers);
}

function resolve_own_sync_urls(array $config, $dataDirSetting) {
    $trustedBase = sync_is_trusted_canonical_url($config['public_base_url'] ?? null);
    if ($trustedBase !== null) {
        $cleanBase = preg_replace('#/sync(?:\.php)?\z#i', '', rtrim($trustedBase, '/'));
        $cleanBase = rtrim((string)$cleanBase, '/');
        $writeUrl = $cleanBase . '/sync.php';
        if (isset($config['read_url']) && is_string($config['read_url']) && $config['read_url'] !== '') {
            $readUrl = $config['read_url'];
        } else {
            $readUrl = $cleanBase . '/' . ltrim((string)$dataDirSetting, '/');
        }
        return [$writeUrl, $readUrl];
    }
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443)
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https');
    $scheme = $isHttps ? 'https' : 'http';
    $host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : (isset($_SERVER['SERVER_NAME']) ? $_SERVER['SERVER_NAME'] : 'localhost');
    $scriptName = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '/sync.php';
    $scriptDir = rtrim(dirname($scriptName), '/\\');
    $writeUrl = $scheme . '://' . $host . $scriptName;
    if (isset($config['read_url']) && is_string($config['read_url']) && $config['read_url'] !== '') {
        $readUrl = $config['read_url'];
    } else {
        $readUrl = $scheme . '://' . $host . ($scriptDir !== '' ? $scriptDir : '') . '/' . $dataDirSetting;
    }
    return [$writeUrl, $readUrl];
}

function sync_accept_allows_html(): bool {
    if (!isset($_SERVER['HTTP_ACCEPT']) || !is_string($_SERVER['HTTP_ACCEPT'])) {
        return false;
    }
    foreach (explode(',', $_SERVER['HTTP_ACCEPT']) as $part) {
        $segs = explode(';', $part);
        $media = strtolower(trim($segs[0] ?? ''));
        if ($media !== 'text/html') {
            continue;
        }
        $qNonZero = true;
        $n = count($segs);
        for ($i = 1; $i < $n; $i++) {
            $param = trim($segs[$i]);
            if (stripos($param, 'q=') === 0) {
                $qVal = trim(substr($param, 2));
                if (is_numeric($qVal)) {
                    $qNonZero = ((float)$qVal) > 0.0;
                }
            }
        }
        if ($qNonZero) {
            return true;
        }
    }
    return false;
}

function sync_is_trusted_canonical_url(mixed $raw): ?string {
    if (!is_string($raw)) {
        return null;
    }
    $trimmed = trim($raw);
    if ($trimmed === '' || !lock_is_valid_url($trimmed)) {
        return null;
    }
    if (str_contains($trimmed, '?') || str_contains($trimmed, '#')) {
        return null;
    }
    return $trimmed;
}

function sync_resolve_trusted_short_url(array $config, array $state, string $dataDir): ?string {
    $fromCfg = sync_is_trusted_canonical_url($config['public_base_url'] ?? null);
    $chosen = $fromCfg;
    if ($chosen === null && isset($state['admin_pubkey']) && is_string($state['admin_pubkey'])) {
        $p = lock_paths($dataDir);
        $del = lock_read_json($p['meta'] . '/delegation.json');
        if (is_array($del)) {
            $wu = sync_is_trusted_canonical_url($del['write_url'] ?? null);
            $ru = sync_is_trusted_canonical_url($del['read_url'] ?? null);
            $ap = isset($del['admin_pub']) && is_string($del['admin_pub']) ? strtolower(trim($del['admin_pub'])) : '';
            $lp = isset($del['lock_pub']) && is_string($del['lock_pub']) ? strtolower(trim($del['lock_pub'])) : '';
            $ia = $del['issued_at'] ?? null;
            $sig = isset($del['sig']) && is_string($del['sig']) ? strtolower(trim($del['sig'])) : '';
            if ($wu !== null && $ru !== null && $ap === strtolower($state['admin_pubkey']) && preg_match('/\A[0-9a-f]{64}\z/', $lp) === 1 && is_int($ia) && $ia > 0 && preg_match('/\A[0-9a-f]{128}\z/', $sig) === 1) {
                $msg = "HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}";
                if (verify_ed25519_detached($sig, $msg, $ap)) {
                    $chosen = $wu;
                }
            }
        }
    }
    if ($chosen === null) {
        return null;
    }
    $short = preg_replace('#/sync\.php\z#i', '', $chosen);
    $short = rtrim((string)$short, '/');
    return ($short !== '') ? $short : null;
}

// Build slot filename for standard channel
function build_slot_filename($pubkey, $channel) {
    return $pubkey . '.' . $channel . '.bin';
}

// Parse slot filename into id and channel
function parse_slot_filename($basename) {
    if (!preg_match('/\A([0-9a-f]{64})\.([a-z0-9_]{1,32})\.bin\z/', $basename, $matches)) {
        return null;
    }
    return [
        'id'      => $matches[1],
        'channel' => $matches[2],
    ];
}

// Load and manage .state.php
$stateFile = dirname($configFile) . DIRECTORY_SEPARATOR . '.state.php';
$now = time();
$state = [];
$stateNeedsSave = false;

if (file_exists($stateFile)) {
    $rawState = file_get_contents($stateFile);
    if ($rawState !== false && strlen($rawState) > 28) {
        $jsonState = substr($rawState, 28);
        $state = json_decode($jsonState, true);
        if (!is_array($state)) {
            $state = [];
            $stateNeedsSave = true;
        }
    } else {
        $stateNeedsSave = true;
    }
} else {
    $stateNeedsSave = true;
}

if (!isset($state['pepper']) || !is_string($state['pepper']) || strlen($state['pepper']) !== 32) {
    $state['pepper'] = bin2hex(random_bytes(16));
    $stateNeedsSave = true;
}
$cfgAdminPub = (isset($config['admin_pubkey']) && is_string($config['admin_pubkey'])) ? strtolower(trim($config['admin_pubkey'])) : '';
if (preg_match('/\A[0-9a-f]{64}\z/', $cfgAdminPub) === 1) {
    if (!isset($state['admin_pubkey']) || $state['admin_pubkey'] !== $cfgAdminPub) {
        $state['admin_pubkey'] = $cfgAdminPub;
        $stateNeedsSave = true;
    }
} elseif (!isset($state['admin_pubkey']) || !is_string($state['admin_pubkey']) || preg_match('/\A[0-9a-f]{64}\z/', $state['admin_pubkey']) !== 1) {
    $state['admin_pubkey'] = str_repeat('0', 64);
    $stateNeedsSave = true;
}
if (!isset($state['nonces']) || !is_array($state['nonces'])) {
    $state['nonces'] = [];
    $stateNeedsSave = true;
}
if (!isset($state['member_buckets']) || !is_array($state['member_buckets'])) {
    $state['member_buckets'] = [];
    $stateNeedsSave = true;
}
if (!isset($state['seal_member_buckets']) || !is_array($state['seal_member_buckets'])) {
    $state['seal_member_buckets'] = [];
    $stateNeedsSave = true;
}
if (!isset($state['media_blobs']) || !is_array($state['media_blobs'])) {
    $state['media_blobs'] = [];
    $stateNeedsSave = true;
}
if (!isset($state['used_bytes'])) {
    $totalUsed = 0;
    $existingBins = glob($dataDir . DIRECTORY_SEPARATOR . '*.*.bin');
    if ($existingBins !== false) {
        foreach ($existingBins as $bf) {
            $sz = filesize($bf);
            if ($sz !== false) {
                $totalUsed += $sz;
            }
        }
    }
    $existingAcls = glob($dataDir . DIRECTORY_SEPARATOR . '*.post_acl.php');
    if ($existingAcls !== false) {
        foreach ($existingAcls as $af) {
            $sz = filesize($af);
            if ($sz !== false) {
                $totalUsed += $sz;
            }
        }
    }
    $state['used_bytes'] = $totalUsed;
    $stateNeedsSave = true;
}

$maxMembers = isset($config['max_members']) ? (int)$config['max_members'] : 300;
$maxUserStorageMb = isset($config['max_user_storage_mb']) ? (int)$config['max_user_storage_mb'] : 25;
if (isset($state['admin_config']) && is_array($state['admin_config'])) {
    if (isset($state['admin_config']['max_total_storage_mb'])) {
        $maxTotalStorageMb = (int)$state['admin_config']['max_total_storage_mb'];
        $maxTotalBytes = $maxTotalStorageMb * 1024 * 1024;
        $softLimitBytes = (int)floor($maxTotalBytes * ($softWarningPct / 100.0));
    }
    if (isset($state['admin_config']['max_members'])) {
        $maxMembers = (int)$state['admin_config']['max_members'];
    }
    if (isset($state['admin_config']['max_user_storage_mb'])) {
        $maxUserStorageMb = (int)$state['admin_config']['max_user_storage_mb'];
    }
}
$maxUserBytesLimit = $maxUserStorageMb * 1024 * 1024;


// Prune nonces older than 120 seconds
foreach ($state['nonces'] as $n => $ts) {
    if ($ts < $now - 120) {
        unset($state['nonces'][$n]);
    }
}

// Prune member buckets idle for over 3600 seconds
foreach ($state['member_buckets'] as $pk => $b) {
    if (isset($b[0]) && $b[0] < $now - 3600) {
        unset($state['member_buckets'][$pk]);
    }
}
foreach ($state['seal_member_buckets'] as $pk => $b) {
    if (isset($b[0]) && $b[0] < $now - 3600) {
        unset($state['seal_member_buckets'][$pk]);
    }
}

function save_state($stateFile, array $state): bool {
    $encoded = json_encode($state, JSON_UNESCAPED_SLASHES);
    if ($encoded === false) {
        return false;
    }
    return sync_atomic_write($stateFile, "<?php __halt_compiler(); ?>\n" . $encoded, 0600);
}

function sync_save_and_respond($statusCode, $lockFp, $stateFile, array $state, $message = null, array $headers = []): never {
    global $config, $dataDir, $channels, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $now;
    if (isset($config, $dataDir, $channels, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $now) && is_array($config) && is_array($channels)) {
        notify_maybe_schedule_shutdown($config, $dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, (int)$now);
    }
    notify_maybe_schedule_shutdown($config, $dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, (int)$now);
    if (!save_state($stateFile, $state)) {
        sync_respond(500, $lockFp, 'Internal Server Error: Failed to persist state', []);
    }
    sync_respond($statusCode, $lockFp, $message, $headers);
}

function sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, array &$state, $pubkey, $now, array $commonHeaders, bool $isSealChannel = false): void {
    if (!empty($disableRateLimit)) {
        return;
    }
    $bucketKey = $isSealChannel ? 'seal_member_buckets' : 'member_buckets';
    $cap = $isSealChannel ? 45.0 : 30.0;
    $refillPerSec = $isSealChannel ? 3.0 : 0.5;
    $retryAfter = $isSealChannel ? '1' : '2';
    if (!isset($state[$bucketKey][$pubkey])) {
        $state[$bucketKey][$pubkey] = [$now, $cap];
    }
    $mb = &$state[$bucketKey][$pubkey];
    $elapsedMb = max(0, $now - $mb[0]);
    $mb[1] = min($cap, $mb[1] + $elapsedMb * $refillPerSec);
    $mb[0] = $now;
    if ($mb[1] < 1.0) {
        save_state($stateFile, $state);
        sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => $retryAfter]));
    }
    $mb[1] -= 1.0;
}

if ($stateNeedsSave) {
    save_state($stateFile, $state);
}

function sync_rate_limit_ip_key(string $rawIp): string {
    $packed = @inet_pton($rawIp);
    if ($packed === false || strlen($packed) !== 16) {
        return $rawIp;
    }
    if (substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $v4 = @inet_ntop(substr($packed, 12, 4));
        return $v4 !== false ? $v4 : $rawIp;
    }
    if ($packed === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01") {
        return '::1';
    }
    $masked = @inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8));
    return $masked !== false ? $masked : $rawIp;
}

// 1-Inode IP rate limiter file
$rlFp = null;
$ipBucketIdx = 0;
$bucket = ['ipTag' => 0, 'lastTs' => $now, 'tokens' => 60.0, 'failCount' => 0];

if (!$disableRateLimit) {
    $rlFile = dirname($configFile) . DIRECTORY_SEPARATOR . 'ratelimit.bin.php';
    $rlFp = fopen($rlFile, 'c+b');
    if ($rlFp === false) {
        sync_respond(500, $lockFp, 'Internal Server Error: Rate limit store failure');
    }
    @chmod($rlFile, 0600);
    $rlSize = fstat($rlFp)['size'];
    if ($rlSize < 65564) {
        fseek($rlFp, 0);
        fwrite($rlFp, "<?php __halt_compiler(); ?>\n" . str_repeat("\0", 65536));
        fflush($rlFp);
    }

    $rawClientIp = isset($_SERVER['REMOTE_ADDR']) ? (string)$_SERVER['REMOTE_ADDR'] : '127.0.0.1';
    $clientIp = sync_rate_limit_ip_key($rawClientIp);
    $ipHash = hash_hmac('sha256', $clientIp, gmdate('Y-m-d') . '|' . $state['pepper'], true);
    $ipBucketIdx = unpack('V', substr($ipHash, 0, 4))[1] & 4095;
    $ipBucketTag = unpack('V', substr($ipHash, 4, 4))[1];
    if ($ipBucketTag === 0) {
        $ipBucketTag = 1;
    }

    fseek($rlFp, 28 + $ipBucketIdx * 16);
    $rawBucket = fread($rlFp, 16);
    if ($rawBucket !== false && strlen($rawBucket) === 16) {
        $bucket = unpack('VipTag/VlastTs/ftokens/VfailCount', $rawBucket);
    } else {
        $bucket = ['ipTag' => 0, 'lastTs' => 0, 'tokens' => 60.0, 'failCount' => 0];
    }

    if ($bucket['ipTag'] !== $ipBucketTag) {
        $bucket = ['ipTag' => $ipBucketTag, 'lastTs' => $now, 'tokens' => 60.0, 'failCount' => 0];
    } else {
        $elapsed = max(0, $now - $bucket['lastTs']);
        if ($bucket['failCount'] >= 10 && $elapsed >= 900) {
            $bucket['failCount'] = 0;
        }
        $bucket['tokens'] = min(60.0, $bucket['tokens'] + $elapsed * 1.0);
        if ($bucket['failCount'] < 10) {
            $bucket['lastTs'] = $now;
        }
    }
}

function write_ip_bucket($rlFp, $idx, array $bucket) {
    global $disableRateLimit;
    if (!empty($disableRateLimit) || $rlFp === null) {
        return;
    }
    fseek($rlFp, 28 + $idx * 16);
    fwrite($rlFp, pack('VVfV', $bucket['ipTag'], $bucket['lastTs'], (float)$bucket['tokens'], (int)$bucket['failCount']));
    fflush($rlFp);
}

function ip_is_locked(array $bucket, $now) {
    global $disableRateLimit;
    if (!empty($disableRateLimit)) {
        return false;
    }
    return $bucket['failCount'] >= 10 && ($now - $bucket['lastTs'] < 900);
}

function sync_fail_ip_and_respond($statusCode, $lockFp, $message, array $commonHeaders) {
    global $disableRateLimit, $rlFp, $ipBucketIdx, $bucket, $now;
    if (empty($disableRateLimit)) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        $bucket['failCount'] = min(100, $bucket['failCount'] + 1);
        if ($bucket['failCount'] >= 10) {
            $bucket['lastTs'] = $now;
        }
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }
    sync_respond($statusCode, $lockFp, $message, $commonHeaders);
}

function sync_consume_ip_token_and_respond($statusCode, $lockFp, $message, array $commonHeaders) {
    global $disableRateLimit, $rlFp, $ipBucketIdx, $bucket, $now;
    if (empty($disableRateLimit)) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        if ($bucket['tokens'] < 1.0) {
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '2']));
        }
        $bucket['tokens'] -= 1.0;
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }
    sync_respond($statusCode, $lockFp, $message, $commonHeaders);
}

// Rebuild index.json atomically
function rebuild_index($dataDir, array $channels) {
    $binFiles = glob($dataDir . DIRECTORY_SEPARATOR . '*.*.bin');
    $indexEntries = [];
    if ($binFiles !== false) {
        foreach ($binFiles as $file) {
            $base = basename($file);
            $parsed = parse_slot_filename($base);
            if ($parsed === null) {
                continue;
            }
            $ch = $parsed['channel'];
            if (!in_array($ch, HUMOCO_SYNC_INDEX_CHANNELS, true)) {
                continue;
            }
            if (!isset($channels[$ch])) {
                continue;
            }
            clearstatcache(true, $file);
            $mtime = filemtime($file);
            $size = filesize($file);
            if ($mtime === false || $size === false) {
                continue;
            }
            $etag = hash_file('sha256', $file);
            $indexEntries[] = [
                'id'      => $parsed['id'],
                'channel' => $ch,
                'mtime'   => $mtime,
                'size'    => $size,
                'etag'    => $etag,
            ];
        }
    }

    usort($indexEntries, function ($a, $b) {
        $c = strcmp($a['channel'], $b['channel']);
        if ($c !== 0) {
            return $c;
        }
        return strcmp($a['id'], $b['id']);
    });

    $indexFile = $dataDir . DIRECTORY_SEPARATOR . 'index.json';
    $indexPayload = json_encode($indexEntries, JSON_UNESCAPED_SLASHES);
    if ($indexPayload !== false) {
        sync_atomic_write($indexFile, $indexPayload);
    }
}

function sync_post_base64url_decode(string $raw): ?string {
    if ($raw === '' || preg_match('/\A[A-Za-z0-9_-]+\z/', $raw) !== 1) {
        return null;
    }
    $rem = strlen($raw) % 4;
    if ($rem === 1) {
        return null;
    }
    $padded = $rem > 0 ? $raw . str_repeat('=', 4 - $rem) : $raw;
    $bin = base64_decode(strtr($padded, '-_', '+/'), true);
    return ($bin === false) ? null : $bin;
}

function sync_post_base64url_encode(string $bin): string {
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function sync_with_post_lock(string $dataDir, string $slotHex, callable $fn): mixed {
    $lockPath = $dataDir . DIRECTORY_SEPARATOR . $slotHex . '.post.lock';
    $fp = @fopen($lockPath, 'c+b');
    if ($fp === false) {
        throw new \RuntimeException('Failed to open post inbox lock file');
    }
    if (!flock($fp, LOCK_EX)) {
        fclose($fp);
        throw new \RuntimeException('Failed to lock post inbox lock file');
    }
    try {
        return $fn();
    } finally {
        flock($fp, LOCK_UN);
        fclose($fp);
    }
}

function sync_decode_post_db(string $raw): ?array {
    $len = strlen($raw);
    if ($len < 12 || substr($raw, 0, 10) !== HUMOCO_POST_DB_MAGIC) {
        return null;
    }
    $hdr = unpack('ncount', substr($raw, 10, 2));
    $count = $hdr['count'];
    $pos = 12;
    $entries = [];
    for ($i = 0; $i < $count; $i++) {
        if ($pos + 29 > $len) {
            return null;
        }
        $meta = unpack('Jreceived_at/Csource_kind', substr($raw, $pos, 9));
        $sourceHash16 = substr($raw, $pos + 9, 16);
        $lenData = unpack('Nraw_len', substr($raw, $pos + 25, 4));
        $rawLen = $lenData['raw_len'];
        $pos += 29;
        if ($rawLen < HUMOCO_POST_ENTRY_HEADER_BYTES || $pos + $rawLen > $len) {
            return null;
        }
        $rawEntry = substr($raw, $pos, $rawLen);
        $pos += $rawLen;
        $entries[] = [
            'received_at'   => (int)$meta['received_at'],
            'source_kind'   => (int)$meta['source_kind'],
            'source_hash16' => $sourceHash16,
            'tag16'         => substr($rawEntry, 56, 16),
            'raw_entry'     => $rawEntry,
        ];
    }
    if ($pos !== $len) {
        return null;
    }
    return $entries;
}

function sync_encode_post_db(array $entries): string {
    $out = HUMOCO_POST_DB_MAGIC . pack('n', count($entries));
    foreach ($entries as $e) {
        $out .= pack('JC', (int)$e['received_at'], (int)$e['source_kind'])
            . $e['source_hash16']
            . pack('N', strlen($e['raw_entry']))
            . $e['raw_entry'];
    }
    return $out;
}

function sync_post_ttl_secs(array $channels): int {
    $days = isset($channels['post']['ttl_days']) ? (int)$channels['post']['ttl_days'] : 90;
    $effectiveDays = $days > 0 ? $days : 90;
    return $effectiveDays * 86400;
}

function sync_prune_post_entries(array &$entries, int $now, int $ttlSecs = HUMOCO_POST_INBOX_TTL_SECS): bool {
    $kept = [];
    $pruned = false;
    foreach ($entries as $e) {
        if ($now >= $e['received_at'] && ($now - $e['received_at']) >= $ttlSecs) {
            $pruned = true;
            continue;
        }
        $kept[] = $e;
    }
    if ($pruned) {
        $entries = $kept;
    }
    return $pruned;
}

function sync_read_post_acl_file(string $aclPath): ?array {
    if (!is_file($aclPath)) {
        return null;
    }
    $raw = @file_get_contents($aclPath);
    if ($raw === false || strlen($raw) <= 28) {
        return null;
    }
    $decoded = json_decode(substr($raw, 28), true);
    if (!is_array($decoded) || !isset($decoded['salt_hex'], $decoded['ticket_hashes_hex'], $decoded['open_token_hashes_hex'])) {
        return null;
    }
    return $decoded;
}

function sync_respond_json_error(int $statusCode, $lockFp, ?string $stateFile, ?array $state, string $msg, array $commonHeaders, ?string $reason = null): never {
    $body = ['error' => $msg];
    if ($reason !== null && $reason !== '') {
        $body['reason'] = $reason;
    }
    $payload = json_encode($body, JSON_UNESCAPED_SLASHES);
    $hdrs = array_merge($commonHeaders, ['Content-Type' => 'application/json; charset=utf-8']);
    if ($stateFile !== null && $state !== null) {
        sync_save_and_respond($statusCode, $lockFp, $stateFile, $state, $payload, $hdrs);
    }
    sync_respond($statusCode, $lockFp, $payload, $hdrs);
}

// Lazy prune expired slots
function lazy_prune_slots($dataDir, array $channels, array &$state, $now) {
    $binFiles = glob($dataDir . DIRECTORY_SEPARATOR . '*.*.bin');
    if ($binFiles !== false && !empty($binFiles)) {
        $changed = false;
        foreach ($binFiles as $file) {
            $base = basename($file);
            $parsed = parse_slot_filename($base);
            if ($parsed === null) {
                continue;
            }
            $id = $parsed['id'];
            $ch = $parsed['channel'];
            if ($ch === 'post') {
                $postTtlSecs = sync_post_ttl_secs($channels);
                sync_with_post_lock($dataDir, $id, static function () use ($file, &$state, $now, $postTtlSecs) {
                    $raw = @file_get_contents($file);
                    if ($raw === false) {
                        return;
                    }
                    $entries = sync_decode_post_db($raw);
                    if ($entries === null) {
                        return;
                    }
                    if (!sync_prune_post_entries($entries, (int)$now, $postTtlSecs)) {
                        return;
                    }
                    $oldSz = strlen($raw);
                    if (empty($entries)) {
                        @unlink($file);
                        $state['used_bytes'] = max(0, $state['used_bytes'] - $oldSz);
                    } else {
                        $newRaw = sync_encode_post_db($entries);
                        if (sync_atomic_write($file, $newRaw, 0600)) {
                            $state['used_bytes'] = max(0, $state['used_bytes'] + (strlen($newRaw) - $oldSz));
                        }
                    }
                });
                continue;
            }
            if (!isset($channels[$ch]['ttl_days'])) {
                continue;
            }
            $ttlDays = (int)$channels[$ch]['ttl_days'];
            if ($ttlDays <= 0) {
                continue;
            }
            clearstatcache(true, $file);
            $mtime = filemtime($file);
            if ($mtime !== false && ($now - $mtime > $ttlDays * 86400)) {
                $size = filesize($file);
                @unlink($file);
                if ($size !== false) {
                    $state['used_bytes'] = max(0, $state['used_bytes'] - $size);
                }
                if ($ch === 'media') {
                    if (isset($state['media_blobs'][$id])) {
                        unset($state['media_blobs'][$id]);
                    }
                } else {
                    $changed = true;
                }
            }
        }
        if ($changed) {
            rebuild_index($dataDir, $channels);
        }
    }
    // Clean up any entries in $state['media_blobs'] whose file <data_dir>/<id>.media.bin no longer exists on disk
    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            $mPath = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
            if (!file_exists($mPath)) {
                $mSize = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                $state['used_bytes'] = max(0, $state['used_bytes'] - $mSize);
                unset($state['media_blobs'][$mId]);
            }
        }
    }
}

// Helper: evict oldest media blobs when space is needed
function evict_oldest_media_for_space($dataDir, array &$state, $neededBytes, $maxTotalBytes, $skipMediaId = null): bool {
    if ($state['used_bytes'] + $neededBytes <= $maxTotalBytes) {
        return true;
    }
    if (!isset($state['media_blobs']) || !is_array($state['media_blobs']) || empty($state['media_blobs'])) {
        return false;
    }

    $candidates = [];
    $evictableTotal = 0;
    foreach ($state['media_blobs'] as $blobId => $blobInfo) {
        if ($skipMediaId !== null && $blobId === $skipMediaId) {
            continue;
        }
        $mFile = $dataDir . DIRECTORY_SEPARATOR . $blobId . '.media.bin';
        $sz = isset($blobInfo['size']) ? (int)$blobInfo['size'] : 0;
        if (file_exists($mFile)) {
            $realSz = filesize($mFile);
            if ($realSz !== false) {
                $sz = $realSz;
            }
        }
        $evictableTotal += $sz;
        $candidates[$blobId] = [
            'mtime' => isset($blobInfo['mtime']) ? (int)$blobInfo['mtime'] : 0,
            'size'  => $sz,
        ];
    }
    // Fail atomically without deleting any media if evicting all media still cannot fit
    if (($state['used_bytes'] - $evictableTotal) + $neededBytes > $maxTotalBytes) {
        return false;
    }

    uksort($candidates, function ($ka, $kb) use ($candidates) {
        $cmp = $candidates[$ka]['mtime'] <=> $candidates[$kb]['mtime'];
        return $cmp !== 0 ? $cmp : strcmp((string)$ka, (string)$kb);
    });

    foreach ($candidates as $blobId => $meta) {
        if ($state['used_bytes'] + $neededBytes <= $maxTotalBytes) {
            break;
        }
        $mFile = $dataDir . DIRECTORY_SEPARATOR . $blobId . '.media.bin';
        if (file_exists($mFile)) {
            @unlink($mFile);
        }
        $state['used_bytes'] = max(0, $state['used_bytes'] - $meta['size']);
        unset($state['media_blobs'][$blobId]);
    }
    return $state['used_bytes'] + $neededBytes <= $maxTotalBytes;
}

// Helper: enforce per-user storage budget with Priority-3 media eviction
function ensure_user_quota_with_media_eviction($dataDir, array &$state, $pubkey, $newSize, $maxUserBytesLimit, $skipSlotBase = null, $skipMediaId = null, $skipCompanionBase = null) {
    if ($maxUserBytesLimit <= 0) {
        return true;
    }
    $userNonMedia = 0;
    $userFiles = glob($dataDir . DIRECTORY_SEPARATOR . $pubkey . '*.bin');
    if ($userFiles !== false) {
        foreach ($userFiles as $uf) {
            $base = basename($uf);
            if ($skipSlotBase !== null && $base === $skipSlotBase) {
                continue;
            }
            if ($skipCompanionBase !== null && $base === $skipCompanionBase) {
                continue;
            }
            $parsed = parse_slot_filename($base);
            if ($parsed !== null && $parsed['id'] === $pubkey && $parsed['channel'] !== 'media' && $parsed['channel'] !== 'post' && $parsed['channel'] !== 'seal') {
                $sz = filesize($uf);
                if ($sz !== false) {
                    $userNonMedia += $sz;
                }
            }
        }
    }
    $aclFileBase = $pubkey . '.post_acl.php';
    if ($skipSlotBase !== $aclFileBase) {
        $aclPath = $dataDir . DIRECTORY_SEPARATOR . $aclFileBase;
        if (is_file($aclPath)) {
            $sz = filesize($aclPath);
            if ($sz !== false) {
                $userNonMedia += $sz;
            }
        }
    }
    if ($userNonMedia + $newSize > $maxUserBytesLimit) {
        return false;
    }

    $userMedia = [];
    $userMediaBytes = 0;
    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey) {
                if ($skipMediaId !== null && $mId === $skipMediaId) {
                    continue;
                }
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                $mSz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                if (file_exists($mFile)) {
                    $realSz = filesize($mFile);
                    if ($realSz !== false) {
                        $mSz = $realSz;
                    }
                }
                $userMediaBytes += $mSz;
                $userMedia[$mId] = [
                    'mtime' => isset($mInfo['mtime']) ? (int)$mInfo['mtime'] : 0,
                    'size'  => $mSz,
                ];
            }
        }
    }
    if ($userNonMedia + $userMediaBytes + $newSize <= $maxUserBytesLimit) {
        return true;
    }

    uksort($userMedia, function ($ka, $kb) use ($userMedia) {
        $cmp = $userMedia[$ka]['mtime'] <=> $userMedia[$kb]['mtime'];
        return $cmp !== 0 ? $cmp : strcmp((string)$ka, (string)$kb);
    });
    foreach ($userMedia as $victimId => $meta) {
        if ($userNonMedia + $userMediaBytes + $newSize <= $maxUserBytesLimit) {
            break;
        }
        $mFile = $dataDir . DIRECTORY_SEPARATOR . $victimId . '.media.bin';
        if (file_exists($mFile)) {
            @unlink($mFile);
        }
        $userMediaBytes -= $meta['size'];
        $state['used_bytes'] = max(0, $state['used_bytes'] - $meta['size']);
        unset($state['media_blobs'][$victimId]);
    }
    return ($userNonMedia + $userMediaBytes + $newSize) <= $maxUserBytesLimit;
}

// Helper: build admin status JSON payload
function build_admin_status_payload($dataDir, array $channels, array $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, ?array $fullConfig = null) {
    $slotCounts = [];
    $channelBytes = [];
    $totalSlotCount = 0;
    foreach (array_keys($channels) as $ch) {
        $b = 0;
        if ($ch === 'media') {
            $c = isset($state['media_blobs']) && is_array($state['media_blobs']) ? count($state['media_blobs']) : 0;
            if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
                foreach ($state['media_blobs'] as $meta) {
                    $b += isset($meta['size']) ? (int)$meta['size'] : 0;
                }
            }
        } else {
            $files = glob($dataDir . DIRECTORY_SEPARATOR . '*.' . $ch . '.bin');
            $c = 0;
            if ($files !== false) {
                foreach ($files as $f) {
                    $p = parse_slot_filename(basename($f));
                    if ($p !== null && $p['channel'] === $ch) {
                        $c++;
                        $sz = @filesize($f);
                        if ($sz !== false) {
                            $b += (int)$sz;
                        }
                    }
                }
            }
            if ($ch === 'post') {
                foreach (glob($dataDir . DIRECTORY_SEPARATOR . '*.post_acl.php') ?: [] as $af) {
                    $sz = @filesize($af);
                    if ($sz !== false) {
                        $b += (int)$sz;
                    }
                }
            }
        }
        $slotCounts[$ch] = $c;
        if ($b > 0) {
            $channelBytes[$ch] = $b;
        }
        $totalSlotCount += $c;
    }

    $maxActiveLockQuarter = null;
    $nowSecs = time();
    $locksRoot = $dataDir . DIRECTORY_SEPARATOR . 'locks';
    if (is_dir($locksRoot)) {
        $qEntries = @scandir($locksRoot);
        if ($qEntries !== false) {
            foreach ($qEntries as $qName) {
                if (!preg_match('/\A(\d{4})-Q([1-4])\z/', $qName, $m)) {
                    continue;
                }
                $qIdx = ((int)$m[1]) * 4 + ((int)$m[2] - 1);
                if (lock_is_retention_expired($qIdx, $nowSecs)) {
                    continue;
                }
                $qDir = $locksRoot . DIRECTORY_SEPARATOR . $qName;
                if (!is_dir($qDir)) {
                    continue;
                }
                $bEntries = @scandir($qDir);
                $hasBucket = false;
                if ($bEntries !== false) {
                    foreach ($bEntries as $bName) {
                        if (
                            preg_match('/\A[0-9a-f]{64}\z/', $bName) === 1
                            && is_file($dataDir . '/.locks_meta/buckets/' . $bName . '.json')
                        ) {
                            $hasBucket = true;
                            break;
                        }
                    }
                }
                if (!$hasBucket) {
                    continue;
                }
                if ($maxActiveLockQuarter === null || $qIdx > $maxActiveLockQuarter) {
                    $maxActiveLockQuarter = $qIdx;
                }
            }
        }
    }

    $lockMetrics = function_exists('lock_collect_status_metrics')
        ? lock_collect_status_metrics($dataDir, $fullConfig ?? [])
        : [
            'lock_used_inodes'     => 0,
            'lock_max_inodes'      => 0,
            'lock_used_buckets'    => 0,
            'lock_max_buckets'     => 0,
            'lock_frozen_buckets'  => 0,
            'lock_selftest_passed' => null,
        ];

    return array_merge([
        'used_bytes'              => $state['used_bytes'],
        'max_bytes'               => $maxTotalBytes,
        'soft_limit_bytes'        => $softLimitBytes,
        'soft_warning'            => ($state['used_bytes'] >= $softLimitBytes),
        'slot_count'              => $totalSlotCount,
        'channel_counts'          => (object)$slotCounts,
        'channel_bytes'           => (object)$channelBytes,
        'admin_pubkey'            => $state['admin_pubkey'],
        'max_members'             => $maxMembers,
        'max_user_bytes'          => $maxUserBytesLimit,
        'protocol_version'        => HUMOCO_SYNC_PROTOCOL_VERSION,
        'server_version'          => HUMOCO_SYNC_SERVER_VERSION,
        'runtime'                 => 'php',
        'max_active_lock_quarter' => $maxActiveLockQuarter,
    ], $lockMetrics);
}

$commonHeaders = [];

// Load members for a channel
function load_channel_members($configFile, $channel) {
    global $config;
    if ($channel === 'seal') {
        $union = [];
        $lockEnabled = is_array($config ?? null) && !empty($config['lock']['enabled']);
        foreach (HUMOCO_SYNC_ADMIN_MEMBER_CHANNELS as $baseCh) {
            if ($baseCh === 'lock' && !$lockEnabled) {
                continue;
            }
            foreach (load_channel_members($configFile, $baseCh) as $pk) {
                $union[$pk] = true;
            }
        }
        return array_keys($union);
    }
    if ($channel === 'card_delta') {
        $channel = 'card';
    } elseif ($channel === 'backup_delta') {
        $channel = 'backup';
    }
    $mFile = dirname($configFile) . DIRECTORY_SEPARATOR . 'members.' . $channel . '.php';
    if (!file_exists($mFile)) {
        if ($channel === 'media') {
            $mFile = dirname($configFile) . DIRECTORY_SEPARATOR . 'members.card.php';
            if (!file_exists($mFile)) {
                return [];
            }
        } else {
            return [];
        }
    }
    $raw = file_get_contents($mFile);
    if ($raw === false || strlen($raw) <= 28) {
        return [];
    }
    $json = substr($raw, 28);
    $data = json_decode($json, true);
    if (!is_array($data) || !isset($data['pubkeys']) || !is_array($data['pubkeys'])) {
        return [];
    }
    return $data['pubkeys'];
}

$method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper($_SERVER['REQUEST_METHOD']) : '';

// =========================================================================
// ROUTE 0: GET sync.php (Browser Mini-Landing Page when Accept includes text/html)
// =========================================================================
if ($method === 'GET' && empty($_GET) && sync_accept_allows_html()) {
    if (!$disableRateLimit) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        if ($bucket['tokens'] < 1.0) {
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '2']));
        }
        $bucket['tokens'] -= 1.0;
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }

    $trustedShortUrl = sync_resolve_trusted_short_url($config, $state, $dataDir);
    $bodyHtml = '<div class="card"><h2>Human Money Postbox</h2><p class="muted">Use this zero-knowledge postbox server in the Human Money App to exchange encrypted vouchers, contacts, backups, and messages.</p>';
    if ($trustedShortUrl !== null) {
        $escUrl = htmlspecialchars($trustedShortUrl, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $deepLink = 'humoco://sync?url=' . rawurlencode($trustedShortUrl);
        $escDeepLink = htmlspecialchars($deepLink, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $bodyHtml .= '<p class="muted">Server address: <code>' . $escUrl . '</code></p>';
        $bodyHtml .= '<p><a class="btn" href="' . $escDeepLink . '">Open in Human Money App</a></p>';
    } else {
        $bodyHtml .= '<p class="muted">Copy the server address from your browser address bar and paste it into the Human Money App under Settings &rarr; Sync Services.</p>';
    }
    $bodyHtml .= '</div>';

    $html = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Human Money Postbox</title>\n<style>:root{--bg:#0f172a;--card:#1e293b;--muted:#94a3b8;--text:#f8fafc;--acc:#38bdf8;--border:#334155;}*{box-sizing:border-box;}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);line-height:1.5;}.wrap{max-width:680px;margin:2rem auto;padding:0 1rem;}.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:1.25rem;}.btn{display:inline-block;margin-top:.85rem;padding:.6rem 1rem;background:var(--acc);color:#062033;font-weight:600;border-radius:8px;text-decoration:none;}.muted{color:var(--muted);font-size:.9rem;}code{background:#0b1220;padding:.1rem .35rem;border-radius:4px;word-break:break-all;}</style>\n</head>\n<body><div class=\"wrap\"><h1>Human Money Postbox</h1>{$bodyHtml}</div></body>\n</html>";

    sync_respond(200, $lockFp, $html, array_merge($commonHeaders, [
        'Content-Type'            => 'text/html; charset=utf-8',
        'Vary'                    => 'Accept',
        'Cache-Control'           => 'no-store',
        'Content-Security-Policy' => "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'",
        'X-Frame-Options'         => 'DENY',
        'X-Content-Type-Options'  => 'nosniff',
        'Referrer-Policy'         => 'no-referrer',
    ]));
}

// =========================================================================
// ROUTE 1: GET sync.php?info
// =========================================================================
if ($method === 'GET' && isset($_GET['info']) && count($_GET) === 1) {
    if (!$disableRateLimit) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        if ($bucket['tokens'] < 1.0) {
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '2']));
        }
        $bucket['tokens'] -= 1.0;
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }

    list(, $readUrl) = resolve_own_sync_urls($config, $dataDirSetting);
    $lockInfo = lock_get_info_payload($config, $configFile, $dataDir, $now);
    $infoChannels = array_keys($channels);
    if ($lockInfo !== null && !in_array('lock', $infoChannels, true)) {
        $infoChannels[] = 'lock';
    }

    $infoResponse = [
        'protocol_version' => HUMOCO_SYNC_PROTOCOL_VERSION,
        'drop_pub'         => $state['admin_pubkey'],
        'read_url'         => $readUrl,
        'register_url'     => isset($config['register_url']) ? $config['register_url'] : null,
        'channels'         => $infoChannels,
        'revocation'       => (isset($state['revocation']) && is_array($state['revocation'])) ? $state['revocation'] : null,
        'lock'             => $lockInfo,
    ];

    sync_respond(200, $lockFp, json_encode($infoResponse, JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type'  => 'application/json; charset=utf-8',
        'Cache-Control' => 'no-store',
    ]));
}

// =========================================================================
// ROUTE 2: HEAD sync.php
// =========================================================================
if ($method === 'HEAD' && empty($_GET)) {
    if (!$disableRateLimit && ip_is_locked($bucket, $now)) {
        sync_respond(429, $lockFp, null, array_merge($commonHeaders, ['Retry-After' => '900']));
    }
    respond_if_revoked($state, $now, $lockFp, $commonHeaders, true);

    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    if (!preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        if (!$disableRateLimit) {
            $bucket['failCount'] = min(100, $bucket['failCount'] + 1);
            if ($bucket['failCount'] >= 10) {
                $bucket['lastTs'] = $now;
            }
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
        }
        sync_respond(400, $lockFp, null, $commonHeaders);
    }

    $lockCfg = lock_cfg($config);
    $channelRaw = isset($_SERVER['HTTP_X_CHANNEL']) ? trim((string)$_SERVER['HTTP_X_CHANNEL']) : '';
    $channel = ($channelRaw !== '') ? $channelRaw : null;
    if ($channel !== null && (!preg_match('/\A[a-z0-9_]{1,32}\z/', $channel) || (!isset($channels[$channel]) && !($channel === 'lock' && $lockCfg['enabled'])))) {
        sync_respond(400, $lockFp, null, $commonHeaders);
    }

    $mediaIdRaw = isset($_SERVER['HTTP_X_MEDIA_ID']) ? strtolower(trim((string)$_SERVER['HTTP_X_MEDIA_ID'])) : '';
    $mediaId = ($mediaIdRaw !== '') ? $mediaIdRaw : null;
    if ($mediaId !== null && !preg_match('/\A[0-9a-f]{64}\z/', $mediaId)) {
        sync_respond(400, $lockFp, null, $commonHeaders);
    }

    if (!$disableRateLimit) {
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }

    $allowedChannels = [];
    foreach ($channels as $chName => $_chCfg) {
        $chMembers = load_channel_members($configFile, (string)$chName);
        if (in_array($pubkey, $chMembers, true)) {
            $allowedChannels[] = (string)$chName;
        }
    }
    if ($lockCfg['enabled']) {
        $lockMembers = load_channel_members($configFile, 'lock');
        if (($state['admin_pubkey'] !== '' && hash_equals($state['admin_pubkey'], $pubkey)) || in_array($pubkey, $lockMembers, true)) {
            $allowedChannels[] = 'lock';
        }
    }

    $authorized = ($channel !== null)
        ? in_array($channel, $allowedChannels, true)
        : !empty($allowedChannels);

    $mediaTtlDays = isset($channels['media']['ttl_days']) ? (int)$channels['media']['ttl_days'] : 90;
    $usedCount = 0;
    $usedBytes = 0;
    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
            if (!file_exists($mFile)) {
                continue;
            }
            clearstatcache(true, $mFile);
            $mTime = filemtime($mFile);
            if ($mTime === false || ($mediaTtlDays > 0 && ($now - $mTime > $mediaTtlDays * 86400))) {
                continue;
            }
            if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey) {
                $usedCount++;
                $usedBytes += isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
            }
        }
    }

    $respHeaders = array_merge($commonHeaders, [
        'Cache-Control'     => 'no-store',
        'X-Drop-Authorized' => $authorized ? 'true' : 'false',
    ]);

    if (!empty($allowedChannels)) {
        $respHeaders['X-Drop-Channels'] = implode(',', $allowedChannels);

        if ($channel !== null && isset($channels[$channel])) {
            $respHeaders['X-Channel-Max-Bytes'] = (string)$channels[$channel]['max_bytes'];
            $ttlDays = isset($channels[$channel]['ttl_days']) ? (int)$channels[$channel]['ttl_days'] : 30;
            if ($ttlDays > 0) {
                $respHeaders['X-Channel-Ttl-Days'] = (string)$ttlDays;
            }

            if ($channel === 'media') {
                if ($mediaId !== null) {
                    $mediaOccupied = false;
                    $mediaEtag = null;
                    if (isset($state['media_blobs'][$mediaId])) {
                        $mediaFile = $dataDir . DIRECTORY_SEPARATOR . $mediaId . '.media.bin';
                        if (file_exists($mediaFile)) {
                            clearstatcache(true, $mediaFile);
                            $mTime = filemtime($mediaFile);
                            if ($mTime !== false && ($mediaTtlDays <= 0 || ($now - $mTime <= $mediaTtlDays * 86400))) {
                                $mediaOccupied = true;
                                if (isset($state['media_blobs'][$mediaId]['owner']) && $state['media_blobs'][$mediaId]['owner'] === $pubkey) {
                                    $hashVal = hash_file('sha256', $mediaFile);
                                    if ($hashVal !== false) {
                                        $mediaEtag = $hashVal;
                                    }
                                }
                            }
                        }
                    }
                    $respHeaders['X-Slot-Occupied'] = $mediaOccupied ? 'true' : 'false';
                    if ($mediaEtag !== null) {
                        $respHeaders['ETag'] = '"' . $mediaEtag . '"';
                    }
                }
            } elseif ($channel !== 'post') {
                $slotPath = $dataDir . DIRECTORY_SEPARATOR . build_slot_filename($pubkey, $channel);
                $occupied = false;
                $slotEtag = null;
                if (file_exists($slotPath)) {
                    clearstatcache(true, $slotPath);
                    $mtime = filemtime($slotPath);
                    if ($mtime !== false && ($ttlDays <= 0 || ($now - $mtime <= $ttlDays * 86400))) {
                        $occupied = true;
                        $hashVal = hash_file('sha256', $slotPath);
                        if ($hashVal !== false) {
                            $slotEtag = $hashVal;
                        }
                    }
                }
                $respHeaders['X-Slot-Occupied'] = $occupied ? 'true' : 'false';
                if ($slotEtag !== null) {
                    $respHeaders['ETag'] = '"' . $slotEtag . '"';
                }
            }
        }

        if (isset($channels['media'])) {
            $respHeaders['X-Media-Max-Count'] = (string)(isset($channels['media']['max_user_count']) ? (int)$channels['media']['max_user_count'] : 12);
            $cfgMediaMaxUserBytes = isset($channels['media']['max_user_bytes']) ? (int)$channels['media']['max_user_bytes'] : 6291456;
            $respHeaders['X-Media-Max-Bytes'] = (string)min($maxUserBytesLimit, $cfgMediaMaxUserBytes);
        }
    }

    $respHeaders['X-Media-Count'] = (string)$usedCount;
    $respHeaders['X-Media-Bytes'] = (string)$usedBytes;

    sync_respond(200, $lockFp, null, $respHeaders);
}

// =========================================================================
// ROUTE 3: PUT sync.php?members&channel=<name> (Admin Update Member Pubkeys)
// =========================================================================
if ($method === 'PUT' && isset($_GET['members']) && empty(array_diff(array_keys($_GET), ['members', 'channel']))) {
    $channel = (isset($_GET['channel']) && is_string($_GET['channel']) && $_GET['channel'] !== '')
        ? $_GET['channel']
        : (isset($_SERVER['HTTP_X_CHANNEL']) ? (string)$_SERVER['HTTP_X_CHANNEL'] : '');
    if (!in_array($channel, HUMOCO_SYNC_ADMIN_MEMBER_CHANNELS, true) || (!isset($channels[$channel]) && $channel !== 'lock')) {
        sync_respond(400, $lockFp, 'Bad Request: Missing or invalid channel', $commonHeaders);
    }

    $adminPub = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($adminPub === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{64}\z/', $adminPub) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;

    if (!hash_equals($state['admin_pubkey'], $adminPub)) {
        sync_fail_ip_and_respond(403, $lockFp, 'Forbidden: Unauthorized admin pubkey', $commonHeaders);
    }
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $rawInput = sync_read_bounded_body(8 * 1024 * 1024, $lockFp, $commonHeaders, 'Payload Too Large: Members list exceeds 8 MiB limit');
    $canonicalMsg = "HUMOCO-DROP-ADMIN-V1\nPUT_MEMBERS\n{$channel}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawInput);

    if (!verify_ed25519_detached($signature, $canonicalMsg, $adminPub)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid admin signature', $commonHeaders);
    }

    if (isset($state['nonces'][$nonce])) {
        sync_respond(409, $lockFp, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $bodyData = lock_json_decode_strict($rawInput, $jsonOk);
    if (!$jsonOk || !is_array($bodyData) || !isset($bodyData['pubkeys']) || !is_array($bodyData['pubkeys'])) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Expected pubkeys array', $commonHeaders);
    }

    $deduped = [];
    foreach ($bodyData['pubkeys'] as $pk) {
        if (!is_string($pk) || !preg_match('/\A[0-9a-f]{64}\z/', $pk)) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid pubkey format (must be 64 lowercase hex)', $commonHeaders);
        }
        $deduped[strtolower($pk)] = true;
    }
    $newMemberPubkeys = array_keys($deduped);
    if (count($newMemberPubkeys) > $maxMembers) {
        sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Exceeds max_members limit', $commonHeaders);
    }
    sort($newMemberPubkeys);

    $membersFile = dirname($configFile) . DIRECTORY_SEPARATOR . 'members.' . $channel . '.php';
    $membersJson = json_encode(['pubkeys' => $newMemberPubkeys], JSON_UNESCAPED_SLASHES);
    if ($membersJson === false || !sync_atomic_write($membersFile, "<?php __halt_compiler(); ?>\n" . $membersJson, 0600)) {
        sync_save_and_respond(500, $lockFp, $stateFile, $state, 'Internal Server Error: Failed to write members file', $commonHeaders);
    }

    // Prune slots for this channel (and inherited delta channels) if pubkey is no longer a member
    if ($channel !== 'lock') {
        $pruneChannels = ($channel === 'card')
            ? ['card', 'card_delta']
            : (($channel === 'backup') ? ['backup', 'backup_delta'] : [$channel]);
        if ($channel === 'post') {
            $memberSet = array_flip($newMemberPubkeys);
            foreach (['*.post.bin', '*.post_acl.php', '*.post.lock'] as $pat) {
                $existingPost = glob($dataDir . DIRECTORY_SEPARATOR . $pat);
                if ($existingPost !== false) {
                    foreach ($existingPost as $pFile) {
                        $bName = basename($pFile);
                        $dot = strpos($bName, '.');
                        $pk = ($dot !== false) ? substr($bName, 0, $dot) : '';
                        if (preg_match('/\A[0-9a-f]{64}\z/', $pk) === 1 && !isset($memberSet[$pk])) {
                            $sz = filesize($pFile);
                            @unlink($pFile);
                            if ($sz !== false && !str_ends_with($bName, '.post.lock')) {
                                $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                            }
                        }
                    }
                }
            }
        } elseif ($channel !== 'media') {
            $memberSet = array_flip($newMemberPubkeys);
            foreach ($pruneChannels as $pCh) {
                $existingSlots = glob($dataDir . DIRECTORY_SEPARATOR . '*.' . $pCh . '.bin');
                if ($existingSlots !== false) {
                    foreach ($existingSlots as $sFile) {
                        $bName = basename($sFile);
                        $parsed = parse_slot_filename($bName);
                        if ($parsed !== null && $parsed['channel'] === $pCh) {
                            if (!isset($memberSet[$parsed['id']])) {
                                $sz = filesize($sFile);
                                @unlink($sFile);
                                if ($sz !== false) {
                                    $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                                }
                            }
                        }
                    }
                }
            }
        }

        if ($channel === 'card' || $channel === 'media') {
            $effectiveMediaSet = array_flip(load_channel_members($configFile, 'media'));
            if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
                foreach ($state['media_blobs'] as $mId => $mInfo) {
                    $owner = isset($mInfo['owner']) ? $mInfo['owner'] : '';
                    if (!isset($effectiveMediaSet[$owner])) {
                        $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                        if (file_exists($mFile)) {
                            $sz = filesize($mFile);
                            @unlink($mFile);
                            if ($sz !== false) {
                                $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                            }
                        } else {
                            $sz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                            $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                        }
                        unset($state['media_blobs'][$mId]);
                    }
                }
            }
        }

        lazy_prune_slots($dataDir, $channels, $state, $now);
        rebuild_index($dataDir, $channels);
    }

    // Option B: prune `<pk>.seal.bin` ONLY when `<pk>` has zero remaining memberships across all channels.
    $effectiveSealSet = array_flip(load_channel_members($configFile, 'seal'));
    $existingSealSlots = glob($dataDir . DIRECTORY_SEPARATOR . '*.seal.bin');
    if ($existingSealSlots !== false) {
        foreach ($existingSealSlots as $sFile) {
            $bName = basename($sFile);
            $parsed = parse_slot_filename($bName);
            if ($parsed !== null && $parsed['channel'] === 'seal' && !isset($effectiveSealSet[$parsed['id']])) {
                $sz = filesize($sFile);
                @unlink($sFile);
                if ($sz !== false) {
                    $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                }
            }
        }
    }

    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
        'status'  => 'ok',
        'channel' => $channel,
        'members' => count($newMemberPubkeys),
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// ROUTE 4: PUT sync.php?revoke (Admin Publish or Clear Revocation Notice)
// =========================================================================
if ($method === 'PUT' && isset($_GET['revoke']) && count($_GET) === 1) {
    $adminPub = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($adminPub === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{64}\z/', $adminPub) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;

    if (!hash_equals($state['admin_pubkey'], $adminPub)) {
        sync_fail_ip_and_respond(403, $lockFp, 'Forbidden: Unauthorized admin pubkey', $commonHeaders);
    }
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $rawInput = sync_read_bounded_body(64 * 1024, $lockFp, $commonHeaders, 'Payload Too Large: Revocation payload exceeds 64 KiB limit');
    $canonicalMsg = "HUMOCO-DROP-ADMIN-V1\nPUT_REVOKE\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawInput);

    if (!verify_ed25519_detached($signature, $canonicalMsg, $adminPub)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid admin signature', $commonHeaders);
    }

    if (isset($state['nonces'][$nonce])) {
        sync_respond(409, $lockFp, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $bodyData = lock_json_decode_strict($rawInput, $jsonOk);
    if (!$jsonOk) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid revocation JSON', $commonHeaders);
    }
    if ($bodyData !== null && (!is_array($bodyData) || ($bodyData !== [] && array_is_list($bodyData)))) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid revocation payload', $commonHeaders);
    }

    $noticeData = $bodyData;
    if (is_array($bodyData) && array_key_exists('notice', $bodyData)) {
        $innerNotice = $bodyData['notice'];
        if ($innerNotice !== null && (!is_array($innerNotice) || ($innerNotice !== [] && array_is_list($innerNotice)))) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid revocation notice wrapper', $commonHeaders);
        }
        $noticeData = $innerNotice;
    }

    $revocationFile = $dataDir . DIRECTORY_SEPARATOR . 'revocation.json';

    // Clear revocation when payload is null or effective_at is null/0 or clear=true or revoked=false
    $shouldClear = ($bodyData === null)
        || (is_array($bodyData) && isset($bodyData['clear']) && $bodyData['clear'] === true)
        || (is_array($bodyData) && array_key_exists('revoked', $bodyData) && $bodyData['revoked'] === false)
        || ($noticeData === null)
        || (!is_array($noticeData) || !array_key_exists('effective_at', $noticeData) || $noticeData['effective_at'] === null || $noticeData['effective_at'] === 0);
    if ($shouldClear) {
        $state['revocation'] = null;
        if (file_exists($revocationFile)) {
            @unlink($revocationFile);
        }
        sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode(['status' => 'ok', 'revoked' => false], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
            'Content-Type' => 'application/json; charset=utf-8',
        ]));
    }

    if (!is_array($noticeData) || !isset($noticeData['issued_at']) || !is_int($noticeData['issued_at']) || $noticeData['issued_at'] <= 0) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid issued_at', $commonHeaders);
    }
    $issuedAt = $noticeData['issued_at'];

    if (isset($state['revocation']['issued_at']) && $issuedAt <= (int)$state['revocation']['issued_at']) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Stale issued_at', $commonHeaders);
    }

    if (!isset($noticeData['effective_at']) || !is_int($noticeData['effective_at']) || $noticeData['effective_at'] <= 0) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid effective_at', $commonHeaders);
    }
    $effectiveAt = $noticeData['effective_at'];

    $rawNoticeDropPub = $noticeData['drop_pub'] ?? null;
    if (!is_string($rawNoticeDropPub) || preg_match('/\A[0-9a-fA-F]{64}\z/', $rawNoticeDropPub) !== 1) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Notice drop_pub mismatch', $commonHeaders);
    }
    $noticeDropPub = strtolower($rawNoticeDropPub);
    if (!hash_equals($state['admin_pubkey'], $noticeDropPub)) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Notice drop_pub mismatch', $commonHeaders);
    }

    $noticeWriteUrl = $noticeData['write_url'] ?? null;
    if (!is_sync_url_valid($noticeWriteUrl)) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid notice write_url', $commonHeaders);
    }
    list($ownWriteUrl, $ownReadUrl) = resolve_own_sync_urls($config, $dataDirSetting);
    $normOwnWrite = strtolower(rtrim($ownWriteUrl, '/'));
    $normOwnRead = strtolower(rtrim($ownReadUrl, '/'));
    $ownWriteTargets = [$normOwnWrite];
    if (str_ends_with($normOwnWrite, '/sync.php')) {
        $ownWriteTargets[] = substr($normOwnWrite, 0, -4);
    } elseif (str_ends_with($normOwnWrite, '/sync')) {
        $ownWriteTargets[] = $normOwnWrite . '.php';
    }
    $normNoticeWrite = strtolower(rtrim($noticeWriteUrl, '/'));
    if (!in_array($normNoticeWrite, $ownWriteTargets, true)) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Notice write_url mismatches this server', $commonHeaders);
    }

    $reason = null;
    if (isset($noticeData['reason']) && $noticeData['reason'] !== null) {
        if (!is_string($noticeData['reason']) || strlen($noticeData['reason']) > 200 || contains_control_chars($noticeData['reason'])) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid reason', $commonHeaders);
        }
        if ($noticeData['reason'] !== '') {
            $reason = $noticeData['reason'];
        }
    }

    $replacement = null;
    if (isset($noticeData['replacement']) && $noticeData['replacement'] !== null) {
        if (!is_array($noticeData['replacement'])) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid replacement', $commonHeaders);
        }
        $repWrite = $noticeData['replacement']['write_url'] ?? null;
        $repRead = $noticeData['replacement']['read_url'] ?? null;
        $rawRepPub = $noticeData['replacement']['drop_pub'] ?? null;
        if (!is_sync_url_valid($repWrite)
            || !is_sync_url_valid($repRead)
            || !is_string($rawRepPub)
            || preg_match('/\A[0-9a-fA-F]{64}\z/', $rawRepPub) !== 1
        ) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid replacement fields', $commonHeaders);
        }
        $repPub = strtolower($rawRepPub);
        $ownTargets = array_merge($ownWriteTargets, [$normOwnRead]);
        $normRepWrite = strtolower(rtrim($repWrite, '/'));
        $normRepRead = strtolower(rtrim($repRead, '/'));
        if (in_array($normRepWrite, $ownTargets, true) || in_array($normRepRead, $ownTargets, true)) {
            sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Self-redirect replacement is not allowed', $commonHeaders);
        }
        $replacement = [
            'write_url' => $repWrite,
            'read_url'  => $repRead,
            'drop_pub'  => $repPub,
        ];
    }

    $rawNoticeSig = $noticeData['signature'] ?? null;
    if (!is_string($rawNoticeSig) || preg_match('/\A[0-9a-fA-F]{128}\z/', $rawNoticeSig) !== 1) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid notice signature format', $commonHeaders);
    }
    $noticeSig = strtolower($rawNoticeSig);

    $cleanNotice = [
        'drop_pub'     => $noticeDropPub,
        'write_url'    => $noticeWriteUrl,
        'issued_at'    => $issuedAt,
        'effective_at' => $effectiveAt,
        'reason'       => $reason,
        'replacement'  => $replacement,
        'signature'    => $noticeSig,
    ];

    $noticeCanonical = build_revocation_canonical_message($cleanNotice);
    if (!verify_ed25519_detached($noticeSig, $noticeCanonical, $state['admin_pubkey'])) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid notice signature', $commonHeaders);
    }

    $revJson = json_encode($cleanNotice, JSON_UNESCAPED_SLASHES);
    if ($revJson === false || !sync_atomic_write($revocationFile, $revJson)) {
        sync_save_and_respond(500, $lockFp, $stateFile, $state, 'Internal Server Error: Failed to write revocation.json', $commonHeaders);
    }

    $state['revocation'] = $cleanNotice;
    $respJson = json_encode([
        'status'     => 'ok',
        'revoked'    => true,
        'revocation' => $cleanNotice,
    ], JSON_UNESCAPED_SLASHES);
    sync_save_and_respond(200, $lockFp, $stateFile, $state, $respJson !== false ? $respJson : '{}', array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// ROUTE 4b: PUT sync.php?admin_config (Admin Update Storage & Member Quotas)
// =========================================================================
if ($method === 'PUT' && isset($_GET['admin_config']) && count($_GET) === 1) {
    $adminPub = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($adminPub === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{64}\z/', $adminPub) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;

    if (!hash_equals($state['admin_pubkey'], $adminPub)) {
        sync_fail_ip_and_respond(403, $lockFp, 'Forbidden: Unauthorized admin pubkey', $commonHeaders);
    }
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $rawInput = sync_read_bounded_body(16 * 1024, $lockFp, $commonHeaders, 'Payload Too Large: Admin config exceeds 16 KiB limit');
    $canonicalMsg = "HUMOCO-DROP-ADMIN-V1\nPUT_ADMIN_CONFIG\n\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawInput);
    if (!verify_ed25519_detached($signature, $canonicalMsg, $adminPub)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid admin signature', $commonHeaders);
    }

    if (isset($state['nonces'][$nonce])) {
        sync_respond(409, $lockFp, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $bodyData = lock_json_decode_strict($rawInput, $jsonOk);
    if (!$jsonOk
        || !is_array($bodyData)
        || !isset($bodyData['max_total_storage_mb'], $bodyData['max_members'], $bodyData['max_user_storage_mb'])
        || !is_int($bodyData['max_total_storage_mb'])
        || !is_int($bodyData['max_members'])
        || !is_int($bodyData['max_user_storage_mb'])) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: Invalid admin_config JSON', $commonHeaders);
    }

    $reqTotalMb = $bodyData['max_total_storage_mb'];
    $reqMembers = $bodyData['max_members'];
    $reqUserMb  = $bodyData['max_user_storage_mb'];

    if ($reqMembers < 1 || $reqMembers > 100000) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: max_members must be between 1 and 100000', $commonHeaders);
    }
    if ($reqUserMb < 10) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: max_user_storage_mb must be at least 10 MB', $commonHeaders);
    }
    if ($reqTotalMb < $reqUserMb || $reqTotalMb > 10485760) {
        sync_save_and_respond(400, $lockFp, $stateFile, $state, 'Bad Request: max_total_storage_mb must be between max_user_storage_mb and 10485760 MB', $commonHeaders);
    }

    $state['admin_config'] = [
        'max_total_storage_mb' => $reqTotalMb,
        'max_members'          => $reqMembers,
        'max_user_storage_mb'  => $reqUserMb,
    ];
    $maxTotalStorageMb = $reqTotalMb;
    $maxTotalBytes     = $maxTotalStorageMb * 1024 * 1024;
    $softLimitBytes    = (int)floor($maxTotalBytes * ($softWarningPct / 100.0));
    $maxMembers        = $reqMembers;
    $maxUserStorageMb  = $reqUserMb;
    $maxUserBytesLimit = $maxUserStorageMb * 1024 * 1024;

    lazy_prune_slots($dataDir, $channels, $state, $now);

    $statusData = build_admin_status_payload($dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $config);
    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode($statusData, JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type'  => 'application/json; charset=utf-8',
        'Cache-Control' => 'no-store',
    ]));
}

// =========================================================================
// ROUTE 4b: POST sync.php?admin_test_mail (Signed Admin Notification Test)
// =========================================================================
if ($method === 'POST' && isset($_GET['admin_test_mail']) && count($_GET) === 1) {
    $adminPub = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($adminPub === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{64}\z/', $adminPub) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (!hash_equals($state['admin_pubkey'], $adminPub)) {
        sync_fail_ip_and_respond(403, $lockFp, 'Forbidden: Unauthorized admin pubkey', $commonHeaders);
    }
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }
    if ($syncPreReadOverflow) {
        sync_respond(413, $lockFp, 'Payload Too Large', $commonHeaders);
    }
    $rawBody = is_string($syncPreReadBody) ? $syncPreReadBody : '';
    $canonicalMsg = "HUMOCO-DROP-ADMIN-V1\nPOST_ADMIN_TEST_MAIL\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawBody);
    if (!verify_ed25519_detached($signature, $canonicalMsg, $adminPub)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid admin signature', $commonHeaders);
    }
    if (isset($state['nonces'][$nonce])) {
        sync_respond(409, $lockFp, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $ncfg = notify_cfg($config);
    if (!$ncfg['enabled']) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Notifications are disabled in configuration', $commonHeaders);
    }
    if ($ncfg['admin_email'] === '') {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid or missing notifications.admin_email', $commonHeaders);
    }
    $statusData = build_admin_status_payload($dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $config);
    [, $body] = notify_build_report($ncfg, $statusData, 'TEST', $now);
    $subj = ($ncfg['language'] === 'de')
        ? '[TEST] Human Money Postbox — Benachrichtigungstest erfolgreich'
        : '[TEST] Human Money Postbox — notification test succeeded';
    // Persist consumed nonce and release global .lock before synchronous mail().
    if (!save_state($stateFile, $state)) {
        sync_respond_json_error(500, $lockFp, $stateFile, $state, 'Internal Server Error: Failed to persist state', $commonHeaders);
    }
    if ($lockFp !== null && is_resource($lockFp)) {
        flock($lockFp, LOCK_UN);
        fclose($lockFp);
        $lockFp = null;
    }
    $mailErr = null;
    if (!notify_send_mail($ncfg, $subj, $body, $mailErr)) {
        sync_respond(502, null, json_encode(['error' => $mailErr ?? 'Failed to send test email'], JSON_UNESCAPED_SLASHES) . "\n", array_merge($commonHeaders, [
            'Content-Type'  => 'application/json; charset=utf-8',
            'Cache-Control' => 'no-store',
        ]));
    }
    sync_respond(200, null, json_encode([
        'status' => 'ok',
        'detail' => 'Sent via PHP mail()',
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type'  => 'application/json; charset=utf-8',
        'Cache-Control' => 'no-store',
    ]));
}

// =========================================================================
// ROUTE 5: GET sync.php?status (Admin Storage Dashboard Info)
// =========================================================================
if ($method === 'GET' && isset($_GET['status']) && count($_GET) === 1) {
    $adminPub = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($adminPub === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{64}\z/', $adminPub) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;

    if (!hash_equals($state['admin_pubkey'], $adminPub)) {
        sync_fail_ip_and_respond(403, $lockFp, 'Forbidden: Unauthorized admin pubkey', $commonHeaders);
    }
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $canonicalMsg = "HUMOCO-DROP-ADMIN-V1\nSTATUS\n\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
    if (!verify_ed25519_detached($signature, $canonicalMsg, $adminPub)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid admin signature', $commonHeaders);
    }

    if (isset($state['nonces'][$nonce])) {
        sync_respond(409, $lockFp, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    lazy_prune_slots($dataDir, $channels, $state, $now);

    $statusData = build_admin_status_payload($dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, $config);

    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode($statusData, JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type'  => 'application/json; charset=utf-8',
        'Cache-Control' => 'no-store',
    ]));
}

// =========================================================================
// ROUTE 6: PUT sync.php (Member Raw Binary Upload)
// =========================================================================
if ($method === 'PUT' && empty($_GET)) {
    respond_if_revoked($state, $now, $lockFp, $commonHeaders);
    $channel = isset($_SERVER['HTTP_X_CHANNEL']) ? trim((string)$_SERVER['HTTP_X_CHANNEL']) : '';
    if (!preg_match('/\A[a-z0-9_]{1,32}\z/', $channel) || !isset($channels[$channel])) {
        sync_respond(400, $lockFp, 'Bad Request: Missing or invalid X-Channel', $commonHeaders);
    }
    if ($channel === 'post') {
        sync_fail_ip_and_respond(400, $lockFp, "Bad Request: Channel 'post' uses ?post_acl and ?post_deposit", $commonHeaders);
    }

    if ($channel !== 'media' && isset($_SERVER['HTTP_X_MEDIA_ID']) && trim((string)$_SERVER['HTTP_X_MEDIA_ID']) !== '') {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: X-Media-Id is only valid on media channel', $commonHeaders);
    }

    $companionPrecondition = null;
    $companionSpec = null;
    if (isset($_SERVER['HTTP_X_IF_COMPANION_MATCH'])) {
        $companionSpec = sync_channel_companion($channel);
        if ($companionSpec === null) {
            sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: X-If-Companion-Match is only valid on backup and backup_delta channels', $commonHeaders);
        }
        $companionPrecondition = sync_parse_companion_precondition((string)$_SERVER['HTTP_X_IF_COMPANION_MATCH'], $lockFp, $commonHeaders);
    }

    $channelCfg = $channels[$channel];
    $maxBytes = (int)$channelCfg['max_bytes'];

    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $channelMembers = load_channel_members($configFile, $channel);
    if (!in_array($pubkey, $channelMembers, true)) {
        sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden: Pubkey is not an authorized member', $commonHeaders);
    }

    $rawBody = sync_read_bounded_body($maxBytes, $lockFp, $commonHeaders);

    if (strlen($rawBody) === 0) {
        sync_respond(400, $lockFp, 'Bad Request: Empty payload', $commonHeaders);
    }

    if ($channel === 'media') {
        $mediaId = isset($_SERVER['HTTP_X_MEDIA_ID']) ? strtolower(trim((string)$_SERVER['HTTP_X_MEDIA_ID'])) : '';
        if (!preg_match('/\A[0-9a-f]{64}\z/', $mediaId)) {
            sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Missing or invalid X-Media-Id', $commonHeaders);
        }
        $canonicalMsg = "HUMOCO-DROP-REQ-V1\nPUT\nmedia:{$mediaId}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawBody);
    } else {
        $canonicalMsg = "HUMOCO-DROP-REQ-V1\nPUT\n{$channel}\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawBody);
    }

    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }

    // Authenticated request: does NOT increment IP failCount! Enforce per-member token bucket
    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders, $channel === 'seal');

    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    lazy_prune_slots($dataDir, $channels, $state, $now);

    if ($channel === 'media') {
        // Ownership check
        if (isset($state['media_blobs'][$mediaId]) && $state['media_blobs'][$mediaId]['owner'] !== $pubkey) {
            sync_save_and_respond(403, $lockFp, $stateFile, $state, 'Forbidden: Media blob owned by another member', $commonHeaders);
        }

        $mediaFile = $dataDir . DIRECTORY_SEPARATOR . $mediaId . '.media.bin';
        $currentMediaEtag = null;
        if (isset($state['media_blobs'][$mediaId]) && file_exists($mediaFile)) {
            $hashVal = hash_file('sha256', $mediaFile);
            if ($hashVal !== false) {
                $currentMediaEtag = $hashVal;
            }
        }
        sync_check_put_preconditions($currentMediaEtag, $lockFp, $stateFile, $state, $commonHeaders);

        $newSize = strlen($rawBody);
        $oldBlobSize = 0;
        if (isset($state['media_blobs'][$mediaId])) {
            $oldBlobSize = (int)$state['media_blobs'][$mediaId]['size'];
        }
        $delta = $newSize - $oldBlobSize;

        // Pre-compute feasibility against non-evictable storage so 507 never needlessly evicts media
        $maxUserCount = isset($channelCfg['max_user_count']) ? (int)$channelCfg['max_user_count'] : 12;
        $maxUserBytes = min($maxUserBytesLimit, isset($channelCfg['max_user_bytes']) ? (int)$channelCfg['max_user_bytes'] : 6291456);
        $maxChannelMb = isset($channelCfg['max_channel_mb']) ? (int)$channelCfg['max_channel_mb'] : 100;
        $maxChannelBytes = $maxChannelMb * 1024 * 1024;
        if ($maxUserCount < 1 || $newSize > $maxUserBytes) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Member media quota exceeded', $commonHeaders);
        }
        if ($newSize > $maxChannelBytes) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Media channel quota exceeded', $commonHeaders);
        }
        $allOtherMediaBytes = 0;
        if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
            foreach ($state['media_blobs'] as $mId => $mInfo) {
                if ($mId !== $mediaId) {
                    $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                    $mSize = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                    if (file_exists($mFile)) {
                        $realSz = filesize($mFile);
                        if ($realSz !== false) {
                            $mSize = $realSz;
                        }
                    }
                    $allOtherMediaBytes += $mSize;
                }
            }
        }
        $nonMediaUsedBytes = max(0, $state['used_bytes'] - $oldBlobSize - $allOtherMediaBytes);
        if (($nonMediaUsedBytes + $newSize) > $maxTotalBytes) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Global sync quota exceeded', $commonHeaders);
        }

        if (!ensure_user_quota_with_media_eviction($dataDir, $state, $pubkey, $newSize, $maxUserBytesLimit, null, $mediaId)) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Account total quota exceeded', $commonHeaders);
        }

        $mediaBlobSize = static function ($mId, $mInfo) use ($dataDir): int {
            $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
            $sz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
            if (file_exists($mFile)) {
                $realSz = filesize($mFile);
                if ($realSz !== false) {
                    $sz = $realSz;
                }
            }
            return $sz;
        };

        // Stage 1: Priority-3 ring-buffer LRU eviction for member's own max_user_count / max_user_bytes
        $userMedia = [];
        $userCount = 0;
        $userBytes = 0;
        if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
            foreach ($state['media_blobs'] as $mId => $mInfo) {
                if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey && $mId !== $mediaId) {
                    $sz = $mediaBlobSize($mId, $mInfo);
                    $userCount++;
                    $userBytes += $sz;
                    $userMedia[$mId] = [
                        'mtime' => isset($mInfo['mtime']) ? (int)$mInfo['mtime'] : 0,
                        'size'  => $sz,
                    ];
                }
            }
        }
        if (($userCount + 1) > $maxUserCount || ($userBytes + $newSize) > $maxUserBytes) {
            uksort($userMedia, function ($ka, $kb) use ($userMedia) {
                $cmp = $userMedia[$ka]['mtime'] <=> $userMedia[$kb]['mtime'];
                return $cmp !== 0 ? $cmp : strcmp((string)$ka, (string)$kb);
            });
            foreach ($userMedia as $victimId => $vMeta) {
                if (($userCount + 1) <= $maxUserCount && ($userBytes + $newSize) <= $maxUserBytes) {
                    break;
                }
                $vFile = $dataDir . DIRECTORY_SEPARATOR . $victimId . '.media.bin';
                if (file_exists($vFile)) {
                    @unlink($vFile);
                }
                $userCount--;
                $userBytes -= $vMeta['size'];
                $state['used_bytes'] = max(0, $state['used_bytes'] - $vMeta['size']);
                unset($state['media_blobs'][$victimId]);
            }
        }
        if (($userCount + 1) > $maxUserCount || ($userBytes + $newSize) > $maxUserBytes) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Member media quota exceeded', $commonHeaders);
        }

        // Stage 2: Priority-3 ring-buffer LRU eviction for global max_channel_mb
        $channelMedia = [];
        $channelMediaBytes = 0;
        if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
            foreach ($state['media_blobs'] as $mId => $mInfo) {
                if ($mId !== $mediaId) {
                    $sz = $mediaBlobSize($mId, $mInfo);
                    $channelMediaBytes += $sz;
                    $channelMedia[$mId] = [
                        'mtime' => isset($mInfo['mtime']) ? (int)$mInfo['mtime'] : 0,
                        'size'  => $sz,
                    ];
                }
            }
        }
        if (($channelMediaBytes + $newSize) > $maxChannelBytes) {
            uksort($channelMedia, function ($ka, $kb) use ($channelMedia) {
                $cmp = $channelMedia[$ka]['mtime'] <=> $channelMedia[$kb]['mtime'];
                return $cmp !== 0 ? $cmp : strcmp((string)$ka, (string)$kb);
            });
            foreach ($channelMedia as $victimId => $vMeta) {
                if (($channelMediaBytes + $newSize) <= $maxChannelBytes) {
                    break;
                }
                $vFile = $dataDir . DIRECTORY_SEPARATOR . $victimId . '.media.bin';
                if (file_exists($vFile)) {
                    @unlink($vFile);
                }
                $channelMediaBytes -= $vMeta['size'];
                $state['used_bytes'] = max(0, $state['used_bytes'] - $vMeta['size']);
                unset($state['media_blobs'][$victimId]);
            }
        }
        if (($channelMediaBytes + $newSize) > $maxChannelBytes) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Media channel quota exceeded', $commonHeaders);
        }

        // Stage 3: Priority-3 ring-buffer LRU eviction for global max_total_storage_mb
        if (($state['used_bytes'] + $delta) > $maxTotalBytes && !evict_oldest_media_for_space($dataDir, $state, $delta, $maxTotalBytes, $mediaId)) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Global sync quota exceeded', $commonHeaders);
        }

        $mediaFile = $dataDir . DIRECTORY_SEPARATOR . $mediaId . '.media.bin';
        if (!sync_atomic_write($mediaFile, $rawBody)) {
            sync_save_and_respond(500, $lockFp, $stateFile, $state, 'Internal Server Error: Failed to write media blob', $commonHeaders);
        }

        $state['media_blobs'][$mediaId] = [
            'owner' => $pubkey,
            'size'  => $newSize,
            'mtime' => $now,
        ];
        $state['used_bytes'] = max(0, $state['used_bytes'] + $delta);
        notify_maybe_schedule_shutdown($config, $dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, (int)$now);
        if (!save_state($stateFile, $state)) {
            sync_respond(500, $lockFp, 'Internal Server Error: Failed to persist state', $commonHeaders);
        }

        $newEtag = hash('sha256', $rawBody);
        sync_respond(200, $lockFp, json_encode([
            'status'  => 'ok',
            'channel' => 'media',
            'bytes'   => $newSize,
            'etag'    => $newEtag,
        ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
            'Content-Type' => 'application/json; charset=utf-8',
            'ETag'         => '"' . $newEtag . '"',
        ]));
    }

    // Standard slot channels (card, card_delta, wot, backup, backup_delta, post)
    $slotFile = $dataDir . DIRECTORY_SEPARATOR . build_slot_filename($pubkey, $channel);
    $currentEtag = null;
    $oldSize = 0;
    if (file_exists($slotFile)) {
        clearstatcache(true, $slotFile);
        $mtime = filemtime($slotFile);
        $ttlDays = (int)$channelCfg['ttl_days'];
        if ($mtime !== false && ($ttlDays <= 0 || ($now - $mtime <= $ttlDays * 86400))) {
            $currentEtag = hash_file('sha256', $slotFile);
            $sz = filesize($slotFile);
            $oldSize = ($sz !== false) ? $sz : 0;
        }
    }

    sync_check_put_preconditions($currentEtag, $lockFp, $stateFile, $state, $commonHeaders);

    $companionFile = null;
    $companionBaseName = null;
    $companionDiskSize = 0;
    $companionReclaimedSize = 0;
    $companionLiveExisted = false;
    $companionDeleteOnCommit = false;
    if ($companionPrecondition !== null && $companionSpec !== null) {
        $companionCh = $companionSpec['channel'];
        $companionDeleteOnCommit = (bool)$companionSpec['delete_on_commit'];
        $companionBaseName = build_slot_filename($pubkey, $companionCh);
        $companionFile = $dataDir . DIRECTORY_SEPARATOR . $companionBaseName;
        $companionEtag = null;
        if (file_exists($companionFile)) {
            clearstatcache(true, $companionFile);
            $compMtime = filemtime($companionFile);
            $compTtlDays = isset($channels[$companionCh]['ttl_days']) ? (int)$channels[$companionCh]['ttl_days'] : (int)$channelCfg['ttl_days'];
            $csz = filesize($companionFile);
            $companionDiskSize = ($csz !== false) ? $csz : 0;
            if ($compMtime !== false && ($compTtlDays <= 0 || ($now - $compMtime <= $compTtlDays * 86400))) {
                $companionEtag = hash_file('sha256', $companionFile);
                $companionLiveExisted = ($companionEtag !== false);
                if ($companionEtag === false) {
                    $companionEtag = null;
                }
            }
        }
        sync_check_companion_precondition($companionPrecondition, $companionEtag, $lockFp, $stateFile, $state, $commonHeaders);
        if ($companionDeleteOnCommit && $companionDiskSize > 0) {
            $companionReclaimedSize = $companionDiskSize;
        }
    }

    // Verify lock signing key availability (anti-amnesia) BEFORE evicting media or committing slot
    try {
        $lockKeys = lock_load_or_init_keys($dataDir);
    } catch (LockAbort $e) {
        sync_save_and_respond($e->status, $lockFp, $stateFile, $state, $e->getMessage(), $commonHeaders);
    }

    // Hard quota check with active priority eviction of oldest media blobs
    $newSize = strlen($rawBody);
    $delta = $newSize - $oldSize - $companionReclaimedSize;
    $totalAllMediaBytes = 0;
    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
            $mSz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
            if (file_exists($mFile)) {
                $realSz = filesize($mFile);
                if ($realSz !== false) {
                    $mSz = $realSz;
                }
            }
            $totalAllMediaBytes += $mSz;
        }
    }
    if (($state['used_bytes'] - $totalAllMediaBytes) + $delta > $maxTotalBytes) {
        sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Global sync quota exceeded', $commonHeaders);
    }

    $slotBaseName = build_slot_filename($pubkey, $channel);
    $skipCompanionBase = $companionDeleteOnCommit ? $companionBaseName : null;
    if ($channel !== 'seal') {
        if (!ensure_user_quota_with_media_eviction($dataDir, $state, $pubkey, $newSize, $maxUserBytesLimit, $slotBaseName, null, $skipCompanionBase)) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Account total quota exceeded', $commonHeaders);
        }
    }
    if ($state['used_bytes'] + $delta > $maxTotalBytes) {
        if (!evict_oldest_media_for_space($dataDir, $state, $delta, $maxTotalBytes)) {
            sync_save_and_respond(507, $lockFp, $stateFile, $state, 'Insufficient Storage: Global sync quota exceeded', $commonHeaders);
        }
    }

    if (!sync_atomic_write($slotFile, $rawBody)) {
        sync_save_and_respond(500, $lockFp, $stateFile, $state, 'Internal Server Error: Failed to write slot', $commonHeaders);
    }

    $actualCompanionReclaimed = 0;
    $companionCleared = false;
    if ($companionDeleteOnCommit && $companionFile !== null && file_exists($companionFile)) {
        if (@unlink($companionFile)) {
            $actualCompanionReclaimed = $companionDiskSize;
            $companionCleared = $companionLiveExisted;
        }
    }

    $state['used_bytes'] = max(0, $state['used_bytes'] + ($newSize - $oldSize - $actualCompanionReclaimed));
    rebuild_index($dataDir, $channels);
    notify_maybe_schedule_shutdown($config, $dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, (int)$now);
    if (!save_state($stateFile, $state)) {
        sync_respond(500, $lockFp, 'Internal Server Error: Failed to persist state', $commonHeaders);
    }

    $newEtag = hash('sha256', $rawBody);
    $ackMsg = "HUMOCO-SLOT-ACK-V1\n{$lockKeys['pkHex']}\n{$pubkey}\n{$channel}\n{$newEtag}\n{$now}";
    $ackSig = bin2hex(sodium_crypto_sign_detached($ackMsg, $lockKeys['sk64']));
    sync_respond(200, $lockFp, json_encode([
        'status'            => 'ok',
        'channel'           => $channel,
        'bytes'             => $newSize,
        'etag'              => $newEtag,
        'companion_cleared' => $companionCleared,
        'slot_ack'          => [
            'lock_pub'  => $lockKeys['pkHex'],
            'pubkey'    => $pubkey,
            'channel'   => $channel,
            'etag'      => $newEtag,
            'timestamp' => $now,
            'sig'       => $ackSig,
        ],
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
        'ETag'         => '"' . $newEtag . '"',
    ]));
}

// =========================================================================
// ROUTE 6b: DELETE sync.php?account (Full Account & Data Wipe)
// =========================================================================
if ($method === 'DELETE' && isset($_GET['account']) && count($_GET) === 1) {
    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $canonicalMsg = "HUMOCO-DROP-REQ-V1\nDELETE_ACCOUNT\n\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }

    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders);

    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $deletedSlots = 0;
    $deletedMedia = 0;
    $existingBins = glob($dataDir . DIRECTORY_SEPARATOR . '*.*.bin');
    if ($existingBins !== false) {
        foreach ($existingBins as $file) {
            $base = basename($file);
            $parsed = parse_slot_filename($base);
            if ($parsed !== null && $parsed['id'] === $pubkey && $parsed['channel'] !== 'media') {
                $sz = filesize($file);
                @unlink($file);
                if ($sz !== false) {
                    $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                }
                $deletedSlots++;
            }
        }
    }
    foreach (['.post_acl.php', '.post.lock'] as $postSuffix) {
        $pFile = $dataDir . DIRECTORY_SEPARATOR . $pubkey . $postSuffix;
        if (is_file($pFile)) {
            $sz = filesize($pFile);
            @unlink($pFile);
            if ($sz !== false && $postSuffix === '.post_acl.php') {
                $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
            }
        }
    }

    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey) {
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                if (file_exists($mFile)) {
                    $sz = filesize($mFile);
                    @unlink($mFile);
                    if ($sz !== false) {
                        $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                    }
                } else {
                    $sz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                    $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                }
                unset($state['media_blobs'][$mId]);
                $deletedMedia++;
            }
        }
    }

    if ($deletedSlots > 0) {
        rebuild_index($dataDir, $channels);
    }

    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
        'status'          => 'ok',
        'deleted_account' => $pubkey,
        'deleted_slots'   => $deletedSlots,
        'deleted_media'   => $deletedMedia,
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// ROUTE 7: DELETE sync.php (Member Slot or Media Delete)
// =========================================================================
if ($method === 'DELETE' && empty($_GET)) {
    respond_if_revoked($state, $now, $lockFp, $commonHeaders);
    $channel = isset($_SERVER['HTTP_X_CHANNEL']) ? trim((string)$_SERVER['HTTP_X_CHANNEL']) : '';
    if (!preg_match('/\A[a-z0-9_]{1,32}\z/', $channel) || !isset($channels[$channel])) {
        sync_respond(400, $lockFp, 'Bad Request: Missing or invalid X-Channel', $commonHeaders);
    }
    if ($channel === 'post') {
        sync_fail_ip_and_respond(400, $lockFp, "Bad Request: Channel 'post' uses ?post_ack", $commonHeaders);
    }

    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $channelMembers = load_channel_members($configFile, $channel);
    $isMember = in_array($pubkey, $channelMembers, true);

    if ($channel === 'media') {
        $mediaId = isset($_SERVER['HTTP_X_MEDIA_ID']) ? strtolower(trim((string)$_SERVER['HTTP_X_MEDIA_ID'])) : '';
        if ($mediaId !== '') {
            if (!preg_match('/\A[0-9a-f]{64}\z/', $mediaId)) {
                sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid X-Media-Id', $commonHeaders);
            }
            $canonicalMsg = "HUMOCO-DROP-REQ-V1\nDELETE\nmedia:{$mediaId}\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
        } else {
            $canonicalMsg = "HUMOCO-DROP-REQ-V1\nDELETE\nmedia\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
        }

        if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
            sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
        }

        if (!$isMember) {
            $ownsRequested = false;
            if ($mediaId !== '') {
                $ownsRequested = isset($state['media_blobs'][$mediaId]['owner'])
                    && $state['media_blobs'][$mediaId]['owner'] === $pubkey;
            } elseif (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
                foreach ($state['media_blobs'] as $mInfo) {
                    if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey) {
                        $ownsRequested = true;
                        break;
                    }
                }
            }
            if (!$ownsRequested) {
                sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden', $commonHeaders);
            }
        }

        sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders);

        if (isset($state['nonces'][$nonce])) {
            sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
        }
        $state['nonces'][$nonce] = $now;

        if ($mediaId !== '') {
            if (isset($state['media_blobs'][$mediaId])) {
                if ($state['media_blobs'][$mediaId]['owner'] !== $pubkey) {
                    sync_save_and_respond(403, $lockFp, $stateFile, $state, 'Forbidden: Media blob owned by another member', $commonHeaders);
                }
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mediaId . '.media.bin';
                if (file_exists($mFile)) {
                    $sz = filesize($mFile);
                    @unlink($mFile);
                    if ($sz !== false) {
                        $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                    }
                } else {
                    $sz = isset($state['media_blobs'][$mediaId]['size']) ? (int)$state['media_blobs'][$mediaId]['size'] : 0;
                    $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                }
                unset($state['media_blobs'][$mediaId]);
            } else {
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mediaId . '.media.bin';
                if (file_exists($mFile)) {
                    $sz = filesize($mFile);
                    @unlink($mFile);
                    if ($sz !== false) {
                        $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                    }
                }
            }
            sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
                'status'  => 'ok',
                'channel' => 'media',
            ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
                'Content-Type' => 'application/json; charset=utf-8',
            ]));
        } else {
            // Delete all media blobs where owner === pubkey
            if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
                foreach ($state['media_blobs'] as $mId => $mInfo) {
                    if (isset($mInfo['owner']) && $mInfo['owner'] === $pubkey) {
                        $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                        if (file_exists($mFile)) {
                            $sz = filesize($mFile);
                            @unlink($mFile);
                            if ($sz !== false) {
                                $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                            }
                        } else {
                            $sz = isset($mInfo['size']) ? (int)$mInfo['size'] : 0;
                            $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
                        }
                        unset($state['media_blobs'][$mId]);
                    }
                }
            }
            sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
                'status'  => 'ok',
                'channel' => 'media',
            ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
                'Content-Type' => 'application/json; charset=utf-8',
            ]));
        }
    }

    // Standard slot channels
    $slotFile = $dataDir . DIRECTORY_SEPARATOR . build_slot_filename($pubkey, $channel);
    $slotExists = file_exists($slotFile);

    $canonicalMsg = "HUMOCO-DROP-REQ-V1\nDELETE\n{$channel}\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }

    if (!$isMember && !$slotExists) {
        sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden', $commonHeaders);
    }

    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders, $channel === 'seal');

    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    if ($slotExists) {
        $sz = filesize($slotFile);
        @unlink($slotFile);
        if ($sz !== false) {
            $state['used_bytes'] = max(0, $state['used_bytes'] - $sz);
        }
        rebuild_index($dataDir, $channels);
    }

    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
        'status'  => 'ok',
        'channel' => $channel,
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// MAILBOX ROUTE A: PUT sync.php?post_acl (Owner Upload Post Inbox ACL)
// =========================================================================
if ($method === 'PUT' && isset($_GET['post_acl']) && count($_GET) === 1) {
    respond_if_revoked($state, $now, $lockFp, $commonHeaders);

    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $rawBody = sync_read_bounded_body(HUMOCO_POST_ACL_MAX_BODY_BYTES, $lockFp, $commonHeaders, 'Payload Too Large: post_acl exceeds limit');
    $canonicalMsg = "HUMOCO-DROP-REQ-V1\nPUT\npost_acl\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawBody);
    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }
    if (!isset($channels['post']) || !in_array($pubkey, load_channel_members($configFile, 'post'), true)) {
        sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden', $commonHeaders);
    }
    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders);
    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $req = lock_json_decode_strict($rawBody, $jsonOk);
    if (!$jsonOk || !is_array($req) || array_diff(array_keys($req), ['salt_b64', 'ticket_hashes_hex', 'open_token_hashes_hex']) !== []
        || !isset($req['salt_b64'], $req['ticket_hashes_hex'], $req['open_token_hashes_hex'])
        || !is_string($req['salt_b64'])
        || !is_array($req['ticket_hashes_hex']) || !array_is_list($req['ticket_hashes_hex'])
        || !is_array($req['open_token_hashes_hex']) || !array_is_list($req['open_token_hashes_hex'])) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid post_acl JSON', $commonHeaders);
    }
    $saltRaw = (strlen($req['salt_b64']) === 22) ? sync_post_base64url_decode($req['salt_b64']) : null;
    if ($saltRaw === null || strlen($saltRaw) !== 16) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'salt_b64 must decode to 16 bytes', $commonHeaders);
    }
    if (count($req['ticket_hashes_hex']) > HUMOCO_POST_ACL_MAX_TICKET_HASHES) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Too many ticket_hashes_hex (max 2000)', $commonHeaders);
    }
    if (count($req['open_token_hashes_hex']) > HUMOCO_POST_ACL_MAX_OPEN_TOKEN_HASHES) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Too many open_token_hashes_hex (max 2)', $commonHeaders);
    }

    $ticketSet = [];
    foreach ($req['ticket_hashes_hex'] as $h) {
        if (!is_string($h)) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid hex identifier', $commonHeaders);
        }
        $tr = trim($h);
        if (preg_match('/\A[0-9a-fA-F]{32}\z/', $tr) !== 1) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid hex identifier length or chars', $commonHeaders);
        }
        $ticketSet[strtolower($tr)] = true;
    }
    $ticketHashes = array_keys($ticketSet);
    sort($ticketHashes, SORT_STRING);

    $openSet = [];
    $openHashes = [];
    foreach ($req['open_token_hashes_hex'] as $h) {
        if (!is_string($h)) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid hex identifier', $commonHeaders);
        }
        $tr = trim($h);
        if (preg_match('/\A[0-9a-fA-F]{32}\z/', $tr) !== 1) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid hex identifier length or chars', $commonHeaders);
        }
        $low = strtolower($tr);
        if (!isset($openSet[$low])) {
            $openSet[$low] = true;
            $openHashes[] = $low;
        }
    }

    $aclPayload = json_encode([
        'salt_hex'              => bin2hex($saltRaw),
        'ticket_hashes_hex'     => $ticketHashes,
        'open_token_hashes_hex' => $openHashes,
        'updated_at'            => $now,
    ], JSON_UNESCAPED_SLASHES);
    if ($aclPayload === false) {
        sync_respond_json_error(500, $lockFp, $stateFile, $state, 'Failed to serialize post_acl', $commonHeaders);
    }
    $aclFileContent = "<?php __halt_compiler(); ?>\n" . $aclPayload;
    $aclPath = $dataDir . DIRECTORY_SEPARATOR . $pubkey . '.post_acl.php';
    $oldAclSize = is_file($aclPath) ? (filesize($aclPath) ?: 0) : 0;
    $newAclSize = strlen($aclFileContent);
    $deltaAcl = $newAclSize - $oldAclSize;

    $totalAllMediaBytes = 0;
    if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
        foreach ($state['media_blobs'] as $mId => $mInfo) {
            $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
            $totalAllMediaBytes += file_exists($mFile) ? (filesize($mFile) ?: 0) : (int)($mInfo['size'] ?? 0);
        }
    }
    if ($deltaAcl > 0) {
        lazy_prune_slots($dataDir, $channels, $state, $now);
        $totalAllMediaBytes = 0;
        if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
            foreach ($state['media_blobs'] as $mId => $mInfo) {
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                $totalAllMediaBytes += file_exists($mFile) ? (filesize($mFile) ?: 0) : (int)($mInfo['size'] ?? 0);
            }
        }
        if (($state['used_bytes'] - $totalAllMediaBytes) + $deltaAcl > $maxTotalBytes) {
            sync_respond_json_error(507, $lockFp, $stateFile, $state, 'Global sync quota exceeded', $commonHeaders);
        }
        if (!ensure_user_quota_with_media_eviction($dataDir, $state, $pubkey, $newAclSize, $maxUserBytesLimit, $pubkey . '.post_acl.php')) {
            sync_respond_json_error(507, $lockFp, $stateFile, $state, 'Account total quota exceeded', $commonHeaders);
        }
        if ($state['used_bytes'] + $deltaAcl > $maxTotalBytes && !evict_oldest_media_for_space($dataDir, $state, $deltaAcl, $maxTotalBytes)) {
            sync_respond_json_error(507, $lockFp, $stateFile, $state, 'Global sync quota exceeded', $commonHeaders);
        }
    }

    if (!sync_atomic_write($aclPath, $aclFileContent, 0600)) {
        sync_respond_json_error(500, $lockFp, $stateFile, $state, 'Failed to persist post_acl', $commonHeaders);
    }
    $state['used_bytes'] = max(0, $state['used_bytes'] + $deltaAcl);

    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
        'status'            => 'ok',
        'ticket_hashes'     => count($ticketHashes),
        'open_token_hashes' => count($openHashes),
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// MAILBOX ROUTE B: GET sync.php?post_salt&slot=<hex64> (Public Salt Fetch)
// =========================================================================
if ($method === 'GET' && isset($_GET['post_salt'], $_GET['slot']) && count($_GET) === 2) {
    respond_if_revoked($state, $now, $lockFp, $commonHeaders);
    if (!$disableRateLimit) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        if ($bucket['tokens'] < 1.0) {
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '2']));
        }
        $bucket['tokens'] -= 1.0;
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }

    $rawSlot = is_string($_GET['slot']) ? $_GET['slot'] : '';
    if (preg_match('/\A[0-9a-f]{64}\z/', $rawSlot) !== 1) {
        sync_respond_json_error(400, $lockFp, null, null, 'Missing or invalid lowercase slot parameter', $commonHeaders);
    }
    if (!isset($channels['post']) || !in_array($rawSlot, load_channel_members($configFile, 'post'), true)) {
        sync_respond_json_error(404, $lockFp, null, null, 'Post inbox ACL not found', $commonHeaders);
    }
    $acl = sync_read_post_acl_file($dataDir . DIRECTORY_SEPARATOR . $rawSlot . '.post_acl.php');
    if ($acl === null || !preg_match('/\A[0-9a-f]{32}\z/', (string)$acl['salt_hex'])) {
        sync_respond_json_error(404, $lockFp, null, null, 'Post inbox ACL not found', $commonHeaders);
    }
    $saltBin = hex2bin($acl['salt_hex']);
    if ($saltBin === false || strlen($saltBin) !== 16) {
        sync_respond_json_error(500, $lockFp, null, null, 'Corrupt stored post_acl salt', $commonHeaders);
    }
    sync_respond(200, $lockFp, json_encode([
        'salt_b64'        => sync_post_base64url_encode($saltBin),
        'max_entry_bytes' => HUMOCO_POST_INBOX_MAX_ENTRY_BYTES,
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type'  => 'application/json; charset=utf-8',
        'Cache-Control' => 'no-store',
    ]));
}

// =========================================================================
// MAILBOX ROUTE C: POST sync.php?post_deposit&slot=<hex64> (Public Ticket Deposit)
// =========================================================================
if ($method === 'POST' && isset($_GET['post_deposit'], $_GET['slot']) && count($_GET) === 2) {
    respond_if_revoked($state, $now, $lockFp, $commonHeaders);
    if (!$disableRateLimit) {
        if (ip_is_locked($bucket, $now)) {
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '900']));
        }
        if ($bucket['tokens'] < 1.0) {
            write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
            sync_respond(429, $lockFp, 'Too Many Requests', array_merge($commonHeaders, ['Retry-After' => '2']));
        }
        $bucket['tokens'] -= 1.0;
        write_ip_bucket($rlFp, $ipBucketIdx, $bucket);
    }

    $rawSlot = is_string($_GET['slot']) ? $_GET['slot'] : '';
    if (preg_match('/\A[0-9a-f]{64}\z/', $rawSlot) !== 1) {
        sync_respond_json_error(400, $lockFp, null, null, 'Missing or invalid lowercase slot parameter', $commonHeaders);
    }

    $rawEntry = sync_read_bounded_body(HUMOCO_POST_INBOX_MAX_ENTRY_BYTES, $lockFp, $commonHeaders, 'Payload too large');
    if ($rawEntry === '') {
        sync_respond_json_error(400, $lockFp, null, null, 'Empty payload', $commonHeaders);
    }

    if (!isset($channels['post']) || !in_array($rawSlot, load_channel_members($configFile, 'post'), true)) {
        sync_respond_json_error(403, $lockFp, null, null, 'Forbidden', $commonHeaders);
    }
    $acl = sync_read_post_acl_file($dataDir . DIRECTORY_SEPARATOR . $rawSlot . '.post_acl.php');
    if ($acl === null) {
        sync_respond_json_error(403, $lockFp, null, null, 'Forbidden', $commonHeaders);
    }

    $rawTicketHdr = isset($_SERVER['HTTP_X_POST_TICKET']) ? trim((string)$_SERVER['HTTP_X_POST_TICKET']) : '';
    $ticketBytes = null;
    if ($rawTicketHdr !== '') {
        $tLen = strlen($rawTicketHdr);
        if (($tLen === 32 || $tLen === 64) && preg_match('/\A[0-9a-fA-F]+\z/', $rawTicketHdr) === 1) {
            $ticketBytes = hex2bin($rawTicketHdr);
        } else {
            $ticketBytes = sync_post_base64url_decode($rawTicketHdr);
        }
    }
    if (!is_string($ticketBytes) || strlen($ticketBytes) < 16 || strlen($ticketBytes) > 64) {
        sync_respond_json_error(403, $lockFp, null, null, 'Forbidden', $commonHeaders);
    }

    $hash16Bin = substr(hash('sha256', $ticketBytes, true), 0, 16);
    $hash16Hex = bin2hex($hash16Bin);
    $matchedPersonal = false;
    foreach ($acl['ticket_hashes_hex'] as $cand) {
        if (is_string($cand) && strlen($cand) === 32 && hash_equals($cand, $hash16Hex)) {
            $matchedPersonal = true;
        }
    }
    $matchedOpen = false;
    foreach ($acl['open_token_hashes_hex'] as $cand) {
        if (is_string($cand) && strlen($cand) === 32 && hash_equals($cand, $hash16Hex)) {
            $matchedOpen = true;
        }
    }
    if (!$matchedPersonal && !$matchedOpen) {
        sync_respond_json_error(403, $lockFp, null, null, 'Forbidden', $commonHeaders);
    }
    $sourceKind = $matchedPersonal ? HUMOCO_POST_SOURCE_PERSONAL : HUMOCO_POST_SOURCE_OPEN_TOKEN;
    if ($sourceKind === HUMOCO_POST_SOURCE_OPEN_TOKEN) {
        $normIp = sync_rate_limit_ip_key(isset($_SERVER['REMOTE_ADDR']) ? (string)$_SERVER['REMOTE_ADDR'] : '127.0.0.1');
        $saltBin = hex2bin((string)$acl['salt_hex']);
        if ($saltBin === false) {
            sync_respond_json_error(500, $lockFp, null, null, 'Corrupt post ACL salt', $commonHeaders);
        }
        $hash16Bin = substr(hash('sha256', "HUMOCO_OPEN_IP_V1\0" . $saltBin . $normIp, true), 0, 16);
    }

    if (strlen($rawEntry) < HUMOCO_POST_ENTRY_HEADER_BYTES) {
        sync_respond_json_error(400, $lockFp, null, null, 'PostBoxEntry shorter than 76-byte header', $commonHeaders);
    }
    $ctLenData = unpack('Nct_len', substr($rawEntry, 72, 4));
    $ctLen = $ctLenData['ct_len'];
    if (!in_array($ctLen, HUMOCO_POST_BOX_TIERS, true) || strlen($rawEntry) !== HUMOCO_POST_ENTRY_HEADER_BYTES + $ctLen) {
        sync_respond_json_error(400, $lockFp, null, null, 'PostBoxEntry ct_len or length mismatch', $commonHeaders);
    }
    $tag16 = substr($rawEntry, 56, 16);
    $postTtlSecs = sync_post_ttl_secs($channels);
    if ($state['used_bytes'] + strlen($rawEntry) + 64 > $maxTotalBytes) {
        lazy_prune_slots($dataDir, $channels, $state, $now);
    }

    $postInboxMaxEntries = (isset($config['post_inbox_max_entries']) && is_int($config['post_inbox_max_entries']) && $config['post_inbox_max_entries'] >= 1 && $config['post_inbox_max_entries'] <= 4096)
        ? $config['post_inbox_max_entries']
        : HUMOCO_POST_INBOX_MAX_ENTRIES;
    $depositResult = sync_with_post_lock($dataDir, $rawSlot, static function () use (
        $dataDir, $rawSlot, $rawEntry, $sourceKind, $hash16Bin, $tag16, $now, &$state, $maxTotalBytes, $postTtlSecs, $postInboxMaxEntries
    ) {
        $inboxFile = $dataDir . DIRECTORY_SEPARATOR . $rawSlot . '.post.bin';
        $oldFileBytes = is_file($inboxFile) ? (filesize($inboxFile) ?: 0) : 0;
        $entries = [];
        if (is_file($inboxFile)) {
            $rawDb = @file_get_contents($inboxFile);
            if ($rawDb === false) {
                return ['status' => 500, 'error' => 'Failed to read inbox'];
            }
            $decoded = sync_decode_post_db($rawDb);
            if ($decoded === null) {
                return ['status' => 500, 'error' => 'Corrupt post inbox file'];
            }
            $entries = $decoded;
        }
        $pruned = sync_prune_post_entries($entries, (int)$now, $postTtlSecs);

        foreach ($entries as $e) {
            if ($e['tag16'] === $tag16) {
                if ($pruned) {
                    if (empty($entries)) {
                        @unlink($inboxFile);
                        $state['used_bytes'] = max(0, $state['used_bytes'] - $oldFileBytes);
                    } else {
                        $enc = sync_encode_post_db($entries);
                        if (sync_atomic_write($inboxFile, $enc, 0600)) {
                            $state['used_bytes'] = max(0, $state['used_bytes'] + (strlen($enc) - $oldFileBytes));
                        }
                    }
                }
                $idemTotalBytes = 0;
                foreach ($entries as $e) {
                    $idemTotalBytes += strlen($e['raw_entry']);
                }
                $idemSpaceLow = ($sourceKind === HUMOCO_POST_SOURCE_PERSONAL)
                    && ((count($entries) * 4) >= ($postInboxMaxEntries * 3) || ($idemTotalBytes * 4) >= (HUMOCO_POST_INBOX_MAX_TOTAL_BYTES * 3));
                return ['status' => 200, 'idempotent' => true, 'tag' => bin2hex($tag16), 'space_low' => $idemSpaceLow];
            }
        }

        $curTotalBytes = 0;
        foreach ($entries as $e) {
            $curTotalBytes += strlen($e['raw_entry']);
        }
        $entryLen = strlen($rawEntry);
        if (count($entries) >= $postInboxMaxEntries) {
            return ['status' => 507, 'error' => 'inbox_full', 'reason' => 'count'];
        }
        if (($curTotalBytes + $entryLen) > HUMOCO_POST_INBOX_MAX_TOTAL_BYTES) {
            return ['status' => 507, 'error' => 'inbox_full', 'reason' => 'bytes'];
        }

        if ($sourceKind === HUMOCO_POST_SOURCE_PERSONAL) {
            $pCount = 0;
            $pBytes = 0;
            foreach ($entries as $e) {
                if ($e['source_kind'] === HUMOCO_POST_SOURCE_PERSONAL && $e['source_hash16'] === $hash16Bin) {
                    $pCount++;
                    $pBytes += strlen($e['raw_entry']);
                }
            }
            if ($pCount >= HUMOCO_POST_INBOX_PERSONAL_MAX_ENTRIES) {
                return ['status' => 507, 'error' => 'ticket_quota_exceeded', 'reason' => 'count'];
            }
            if (($pBytes + $entryLen) > HUMOCO_POST_INBOX_PERSONAL_MAX_BYTES) {
                return ['status' => 507, 'error' => 'ticket_quota_exceeded', 'reason' => 'bytes'];
            }
        } else {
            $oCount = 0;
            $oBytes = 0;
            $oIpCount = 0;
            foreach ($entries as $e) {
                if ($e['source_kind'] === HUMOCO_POST_SOURCE_OPEN_TOKEN) {
                    $oCount++;
                    $oBytes += strlen($e['raw_entry']);
                    if ($e['source_hash16'] === $hash16Bin) {
                        $oIpCount++;
                    }
                }
            }
            if ($oIpCount >= HUMOCO_POST_INBOX_OPEN_TOKEN_PER_IP_MAX_ENTRIES) {
                return ['status' => 429, 'error' => 'open_token_ip_quota_exceeded', 'reason' => 'count'];
            }
            if ($oCount >= HUMOCO_POST_INBOX_OPEN_TOKEN_MAX_ENTRIES) {
                return ['status' => 507, 'error' => 'open_token_quota_exceeded', 'reason' => 'count'];
            }
            if (($oBytes + $entryLen) > HUMOCO_POST_INBOX_OPEN_TOKEN_MAX_BYTES) {
                return ['status' => 507, 'error' => 'open_token_quota_exceeded', 'reason' => 'bytes'];
            }
        }

        $entries[] = [
            'received_at'   => (int)$now,
            'source_kind'   => $sourceKind,
            'source_hash16' => $hash16Bin,
            'tag16'         => $tag16,
            'raw_entry'     => $rawEntry,
        ];
        $encoded = sync_encode_post_db($entries);
        $deltaBytes = strlen($encoded) - $oldFileBytes;

        $totalAllMediaBytes = 0;
        if (isset($state['media_blobs']) && is_array($state['media_blobs'])) {
            foreach ($state['media_blobs'] as $mId => $mInfo) {
                $mFile = $dataDir . DIRECTORY_SEPARATOR . $mId . '.media.bin';
                $totalAllMediaBytes += file_exists($mFile) ? (filesize($mFile) ?: 0) : (int)($mInfo['size'] ?? 0);
            }
        }
        if ($deltaBytes > 0) {
            if (($state['used_bytes'] - $totalAllMediaBytes) + $deltaBytes > $maxTotalBytes) {
                return ['status' => 507, 'error' => 'inbox_full', 'reason' => 'bytes'];
            }
            if ($state['used_bytes'] + $deltaBytes > $maxTotalBytes && !evict_oldest_media_for_space($dataDir, $state, $deltaBytes, $maxTotalBytes)) {
                return ['status' => 507, 'error' => 'inbox_full', 'reason' => 'bytes'];
            }
        }

        if (!sync_atomic_write($inboxFile, $encoded, 0600)) {
            return ['status' => 500, 'error' => 'Failed to persist post inbox'];
        }
        $state['used_bytes'] = max(0, $state['used_bytes'] + $deltaBytes);
        $newTotalBytes = $curTotalBytes + $entryLen;
        $spaceLow = ($sourceKind === HUMOCO_POST_SOURCE_PERSONAL)
            && ((count($entries) * 4) >= ($postInboxMaxEntries * 3) || ($newTotalBytes * 4) >= (HUMOCO_POST_INBOX_MAX_TOTAL_BYTES * 3));
        return ['status' => 200, 'idempotent' => false, 'tag' => bin2hex($tag16), 'space_low' => $spaceLow];
    });

    if ($depositResult['status'] !== 200) {
        $errHeaders = $commonHeaders;
        if ($depositResult['status'] === 429 && $depositResult['error'] === 'open_token_ip_quota_exceeded') {
            $errHeaders['Retry-After'] = '15';
        }
        sync_respond_json_error($depositResult['status'], $lockFp, $stateFile, $state, $depositResult['error'], $errHeaders, $depositResult['reason'] ?? null);
    }
    $okBody = [
        'status'     => 'ok',
        'tag'        => $depositResult['tag'],
        'idempotent' => $depositResult['idempotent'],
    ];
    if (!empty($depositResult['space_low'])) {
        $okBody['space_low'] = true;
    }
    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode($okBody, JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

// =========================================================================
// MAILBOX ROUTE D: GET sync.php?post_inbox (Owner Pull Post Inbox HMPOST02)
// =========================================================================
if ($method === 'GET' && isset($_GET['post_inbox']) && count($_GET) === 1) {
    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }
    $rawBody = sync_read_bounded_body(16, $lockFp, $commonHeaders, 'GET ?post_inbox body must be empty');
    if ($rawBody !== '') {
        sync_respond_json_error(400, $lockFp, null, null, 'GET ?post_inbox body must be empty', $commonHeaders);
    }
    $canonicalMsg = "HUMOCO-DROP-REQ-V1\nGET\npost_inbox\n{$timestamp}\n{$nonce}\n" . hash('sha256', '');
    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }
    if (!isset($channels['post']) || !in_array($pubkey, load_channel_members($configFile, 'post'), true)) {
        sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden', $commonHeaders);
    }
    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders);
    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $inboxFile = $dataDir . DIRECTORY_SEPARATOR . $pubkey . '.post.bin';
    $entries = [];
    if (is_file($inboxFile)) {
        $rawDb = @file_get_contents($inboxFile);
        if ($rawDb === false) {
            sync_respond_json_error(500, $lockFp, $stateFile, $state, 'Failed to read inbox', $commonHeaders);
        }
        $decoded = sync_decode_post_db($rawDb);
        if ($decoded === null) {
            sync_respond_json_error(500, $lockFp, $stateFile, $state, 'Corrupt post inbox file', $commonHeaders);
        }
        $entries = $decoded;
    }
    $postTtlSecs = sync_post_ttl_secs($channels);
    $valid = [];
    foreach ($entries as $e) {
        if ($now < $e['received_at'] || ($now - $e['received_at']) < $postTtlSecs) {
            $valid[] = $e['raw_entry'];
        }
    }
    $hmpost02 = HUMOCO_POST_SLOT_MAGIC . pack('n', count($valid)) . implode('', $valid);
    $etag = hash('sha256', $hmpost02);

    if (isset($_SERVER['HTTP_IF_NONE_MATCH'])) {
        $rawInm = (string)$_SERVER['HTTP_IF_NONE_MATCH'];
        foreach (explode(',', $rawInm) as $part) {
            $cand = trim($part);
            if ($cand === '*' || ($cand !== '' && hash_equals($etag, sync_normalize_etag_token($cand)))) {
                sync_save_and_respond(304, $lockFp, $stateFile, $state, null, array_merge($commonHeaders, [
                    'ETag'          => '"' . $etag . '"',
                    'Cache-Control' => 'no-store',
                ]));
            }
        }
    }

    notify_maybe_schedule_shutdown($config, $dataDir, $channels, $state, $maxTotalBytes, $softLimitBytes, $maxMembers, $maxUserBytesLimit, (int)$now);
    if (!save_state($stateFile, $state)) {
        sync_respond(500, $lockFp, 'Internal Server Error: Failed to persist state', []);
    }
    if ($lockFp !== null && is_resource($lockFp)) {
        flock($lockFp, LOCK_UN);
        fclose($lockFp);
    }
    http_response_code(200);
    foreach ($commonHeaders as $k => $v) {
        header($k . ': ' . $v);
    }
    header('Content-Type: application/octet-stream');
    header('ETag: "' . $etag . '"');
    header('Cache-Control: no-store');
    echo $hmpost02;
    exit;
}

// =========================================================================
// MAILBOX ROUTE E: POST sync.php?post_ack (Owner Acknowledge Tag Deletions)
// =========================================================================
if ($method === 'POST' && isset($_GET['post_ack']) && count($_GET) === 1) {
    $pubkey = isset($_SERVER['HTTP_X_DROP_PUBKEY']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_PUBKEY'])) : '';
    $timestampRaw = isset($_SERVER['HTTP_X_DROP_TIMESTAMP']) ? trim((string)$_SERVER['HTTP_X_DROP_TIMESTAMP']) : '';
    $nonce = isset($_SERVER['HTTP_X_DROP_NONCE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_NONCE'])) : '';
    $signature = isset($_SERVER['HTTP_X_DROP_SIGNATURE']) ? strtolower(trim((string)$_SERVER['HTTP_X_DROP_SIGNATURE'])) : '';

    if ($timestampRaw === '' || !sync_is_int_timestamp($timestampRaw) || !preg_match('/\A[0-9a-f]{32}\z/', $nonce) || !preg_match('/\A[0-9a-f]{128}\z/', $signature) || !preg_match('/\A[0-9a-f]{64}\z/', $pubkey)) {
        sync_fail_ip_and_respond(400, $lockFp, 'Bad Request: Invalid auth headers', $commonHeaders);
    }
    $timestamp = (int)$timestampRaw;
    if (abs($now - $timestamp) > 60) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Timestamp outside allowed window', $commonHeaders);
    }

    $rawBody = sync_read_bounded_body(16 * 1024, $lockFp, $commonHeaders, 'Payload Too Large: post_ack exceeds limit');
    $canonicalMsg = "HUMOCO-DROP-REQ-V1\nPOST\npost_ack\n{$timestamp}\n{$nonce}\n" . hash('sha256', $rawBody);
    if (!verify_ed25519_detached($signature, $canonicalMsg, $pubkey)) {
        sync_fail_ip_and_respond(401, $lockFp, 'Unauthorized: Invalid request signature', $commonHeaders);
    }
    if (!isset($channels['post']) || !in_array($pubkey, load_channel_members($configFile, 'post'), true)) {
        sync_consume_ip_token_and_respond(403, $lockFp, 'Forbidden', $commonHeaders);
    }
    sync_check_member_ratelimit($disableRateLimit, $lockFp, $stateFile, $state, $pubkey, $now, $commonHeaders);
    if (isset($state['nonces'][$nonce])) {
        sync_save_and_respond(409, $lockFp, $stateFile, $state, 'Conflict: Replay detected', $commonHeaders);
    }
    $state['nonces'][$nonce] = $now;

    $req = lock_json_decode_strict($rawBody, $jsonOk);
    if (!$jsonOk || !is_array($req) || array_diff(array_keys($req), ['tags']) !== [] || !isset($req['tags']) || !is_array($req['tags']) || !array_is_list($req['tags'])) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid post_ack JSON', $commonHeaders);
    }
    if (count($req['tags']) > HUMOCO_POST_ACK_MAX_TAGS) {
        sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Too many tags in post_ack (max 64)', $commonHeaders);
    }
    $ackSet = [];
    foreach ($req['tags'] as $t) {
        if (!is_string($t)) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid tag hex', $commonHeaders);
        }
        $tr = trim($t);
        if (preg_match('/\A[0-9a-fA-F]{32}\z/', $tr) !== 1) {
            sync_respond_json_error(400, $lockFp, $stateFile, $state, 'Invalid hex identifier length or chars', $commonHeaders);
        }
        $ackSet[hex2bin(strtolower($tr))] = true;
    }

    $postTtlSecs = sync_post_ttl_secs($channels);
    $ackResult = sync_with_post_lock($dataDir, $pubkey, static function () use ($dataDir, $pubkey, $ackSet, $now, &$state, $postTtlSecs) {
        $inboxFile = $dataDir . DIRECTORY_SEPARATOR . $pubkey . '.post.bin';
        if (!is_file($inboxFile)) {
            return ['status' => 200, 'acked' => 0];
        }
        $rawDb = @file_get_contents($inboxFile);
        if ($rawDb === false) {
            return ['status' => 500, 'error' => 'Failed to read inbox'];
        }
        $entries = sync_decode_post_db($rawDb);
        if ($entries === null) {
            return ['status' => 500, 'error' => 'Corrupt post inbox file'];
        }
        $oldBytes = strlen($rawDb);
        $pruned = sync_prune_post_entries($entries, (int)$now, $postTtlSecs);
        $before = count($entries);
        $kept = [];
        foreach ($entries as $e) {
            if (!isset($ackSet[$e['tag16']])) {
                $kept[] = $e;
            }
        }
        $acked = $before - count($kept);
        if (empty($kept)) {
            @unlink($inboxFile);
            $state['used_bytes'] = max(0, $state['used_bytes'] - $oldBytes);
        } elseif ($acked > 0 || $pruned) {
            $encoded = sync_encode_post_db($kept);
            if (!sync_atomic_write($inboxFile, $encoded, 0600)) {
                return ['status' => 500, 'error' => 'Failed to persist post inbox'];
            }
            $state['used_bytes'] = max(0, $state['used_bytes'] + (strlen($encoded) - $oldBytes));
        }
        return ['status' => 200, 'acked' => $acked];
    });

    if ($ackResult['status'] !== 200) {
        sync_respond_json_error($ackResult['status'], $lockFp, $stateFile, $state, $ackResult['error'], $commonHeaders);
    }
    sync_save_and_respond(200, $lockFp, $stateFile, $state, json_encode([
        'status' => 'ok',
        'acked'  => $ackResult['acked'],
    ], JSON_UNESCAPED_SLASHES), array_merge($commonHeaders, [
        'Content-Type' => 'application/json; charset=utf-8',
    ]));
}

header('Allow: GET, HEAD, PUT, DELETE, POST');
sync_respond(405, $lockFp, 'Method Not Allowed', $commonHeaders);
