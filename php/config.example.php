<?php // config.php – adjust to your needs
return [
    'admin_pubkey'         => '0000000000000000000000000000000000000000000000000000000000000000', // 64-hex Ed25519 VerifyingKey (D_ed)
    'data_dir'             => 'd-0000000000000000', // deterministic directory name, part of read_url (keep identical when moving hosts!)
    'public_base_url'      => null,                 // canonical https:// sync URL (set to the NEW domain after a server move; never inferred from HTTP_HOST)
    'register_url'         => null,                 // optional registration URL for public sync services
    'max_members'          => 300,                  // max pubkeys per channel list
    'max_total_storage_mb' => 2048,                 // total quota across all channels (soft warning at 80%, hard 507 at 100%)
    'max_user_storage_mb'  => 25,                   // total quota per member across all channels (min 10 MB)

    // Set to true (or export HUMOCO_DISABLE_RATE_LIMIT=1 in env) to disable the IP rate limiter
    // for local multi-wallet development and testing. Keep false in production.
    'disable_rate_limit'   => false,

    'channels' => [
        'card'         => ['max_bytes' => 524288,  'ttl_days' => 30],
        'card_delta'   => ['max_bytes' => 131072,  'ttl_days' => 30],
        'wot'          => ['max_bytes' => 524288,  'ttl_days' => 30],
        'backup'       => ['max_bytes' => 8388608, 'ttl_days' => 180],
        'backup_delta' => ['max_bytes' => 1048576, 'ttl_days' => 180],
        'seal'         => ['max_bytes' => 16384,   'ttl_days' => 365],
        'post'         => ['max_bytes' => 524288,  'ttl_days' => 90], // increase e.g. to 120+ if members stay offline longer between server moves
        'media'        => [
            'max_bytes'      => 524288,  // max 512 KB per encrypted image blob
            'max_user_count' => 12,      // max 12 images per member
            'max_user_bytes' => 6291456, // max 6 MB total media per member
            'max_channel_mb' => 512,     // max 512 MB across all media blobs
            'ttl_days'       => 90,      // 90 days retention
        ],
    ],

    // Lock channel settings (SPEC.md Section 6, docs/OPERATOR_GUIDE.md)
    'lock' => [
        // Set to false on an old decommissioned server AFTER moving to a new domain (and delete
        // <data_dir>/.lock_key.php) — active revocations still serve HTTP 410 + signed signpost.
        'enabled'                      => true,
        'max_retention_quarter'        => 8159,  // 2039-Q4
        'max_retention_quarters_ahead' => 44,    // max 11 years ahead of current quarter (0 = disabled)
        'max_inodes'                   => 50000, // 80% soft warning in ?info, hard 507 on new tickets at 100%
        'max_buckets'                  => 50000, // hard cap on tracked lock buckets
        'max_entries_per_bucket'       => 1024,  // max slots per unbound series bucket
        'max_entries_per_bound_bucket' => 512,   // max slots per single-voucher bound bucket
        'pow_base_bits'                => 0,
        // Keep false by default for stronger spam protection (requires a verified/registered account;
        // operator can see which account requested a new bucket ticket, amounts/balances stay blind).
        'allow_pow_tickets'            => false,
        'ticket_pow_bits'              => 16,
    ],

    // Optional operator alerts & monthly Zero-PII report via PHP mail() (no SMTP password required).
    // Note: some shared hosters disable mail() or filter unaligned senders; test with
    // `php sync.php --test-mail` or the signed admin endpoint `POST ?admin_test_mail`.
    'notifications' => [
        'enabled'              => false,
        'language'             => 'en',   // 'en' | 'de'
        'admin_email'          => '',     // recipient email address
        'from_address'         => '',     // optional From header (defaults to noreply@<host>)
        'monthly_report'       => false,
        'alert_cooldown_hours' => 24,
        'storage_warn_percent' => 80,
    ],
];
