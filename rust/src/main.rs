#![forbid(unsafe_code)]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use tracing::{error, info};

use human_money_postbox::admin_cli;
use human_money_postbox::build_router;
use human_money_postbox::config::Config;
use human_money_postbox::crypto::{
    canonical_revocation_message, format_admin_post_lock_selftest_message,
    format_admin_post_test_mail_message, format_admin_put_config_message,
    format_admin_put_lock_delegate_message, format_admin_put_members_message,
    format_admin_put_revoke_message, format_admin_status_message, format_delete_account_message,
    format_lock_delegate_signature_message, hash_admin_token, leading_zero_bits,
    parse_member_message, random_hex, sha256_hex, unix_now, RevocationNotice,
    RevocationReplacementTarget,
};
use human_money_postbox::db::SyncDb;
use human_money_postbox::locks::LockDelegation;
use human_money_postbox::notifier;
use human_money_postbox::state::AppState;
use human_money_postbox::update;

#[derive(Parser)]
#[command(
    name = "human-money-postbox",
    version,
    about = "High-performance Hybrid Rust Postbox Server for Human Money"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP sync, public registration, and admin server
    Serve {
        /// Path to TOML configuration file (or set HUMOCO_SYNC_CONFIG)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Optional bind address override (e.g. 0.0.0.0:8080)
        #[arg(short, long)]
        bind: Option<String>,
    },
    /// Generate an Argon2id or SHA-256 hash for security.admin_token_hash / api_bearer_token_hash
    HashToken {
        /// Plaintext token to hash (if omitted and --stdin is not set, generates a random 32-byte token)
        #[arg(long)]
        token: Option<String>,
        /// Read plaintext token from stdin (avoids exposing secret in process list)
        #[arg(long)]
        stdin: bool,
        /// Output sha256:<hex> format instead of Argon2id (useful for high-rate webhook bearer tokens)
        #[arg(long)]
        sha256: bool,
    },
    /// Validate a config.toml file without starting the server
    CheckConfig {
        /// Path to TOML configuration file (or set HUMOCO_SYNC_CONFIG)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Print only the loopback-reachable bind address (host:port) for health checks
        #[arg(long)]
        print_bind: bool,
    },
    /// Print a ready-to-edit config.toml template
    GenerateConfig {
        #[arg(long, value_enum, default_value_t = ConfigPreset::Hybrid)]
        mode: ConfigPreset,
        #[arg(long, default_value = "")]
        admin_pubkey: String,
        #[arg(long, default_value = "https://sync.example.org")]
        public_url: String,
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        #[arg(long)]
        data_dir: Option<String>,
    },
    /// Deterministic Ed25519 test vector helper for blackbox integration tests
    SignTest {
        #[command(subcommand)]
        action: SignTestCmd,
    },
    /// Run lock quarterly retention garbage collection at a given Unix timestamp
    LockGc {
        /// Path to TOML configuration file (or set HUMOCO_SYNC_CONFIG)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Simulated current Unix timestamp in seconds
        #[arg(long)]
        now_secs: u64,
    },
    /// Generate a fresh Ed25519 operator keypair for server.admin_pubkey and lock delegation
    AdminKeygen {
        /// Write the 64-hex secret key to this new file (mode 0600 on Unix; refuses to overwrite)
        #[arg(long)]
        out_key: Option<PathBuf>,
    },
    /// Fetch ?info, sign 5-field HUMOCO-LOCK-DELEGATE-V1 locally, upload PUT ?lock_delegate, and verify
    ActivateLock {
        /// Postbox base or /sync.php URL (https:// required except loopback http://)
        #[arg(long)]
        url: String,
        /// Path to file containing the 64-hex admin secret key (reads from stdin if omitted; never passed as CLI arg)
        #[arg(long)]
        sk_file: Option<PathBuf>,
    },
    /// Verify a signed postbox-release-manifest.json (and optionally a local binary or Docker digest)
    VerifyRelease {
        /// Path to downloaded postbox-release-manifest.json
        #[arg(long)]
        manifest: PathBuf,
        /// Optional artifact architecture key (e.g. linux-x86_64, linux-aarch64, php-zip)
        #[arg(long)]
        arch: Option<String>,
        /// Optional local file path to verify against the manifest's size and SHA-256
        #[arg(long)]
        file: Option<PathBuf>,
        /// Print the verified Docker image digest (image@sha256:...)
        #[arg(long)]
        docker: bool,
        /// Override current installed SemVer version (defaults to compiled binary version)
        #[arg(long)]
        current_version: Option<String>,
        /// Reject manifests with manifest_seq below this threshold
        #[arg(long, default_value_t = 0)]
        min_seq: u64,
        /// Treat equal version as update_available instead of up_to_date
        #[arg(long)]
        allow_same_version: bool,
        /// Override active verifying key hex (testing only)
        #[arg(long)]
        pubkey: Option<String>,
        /// Override backup verifying key hex (testing only)
        #[arg(long)]
        backup_pubkey: Option<String>,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum ConfigPreset {
    Friends,
    Public,
    Hybrid,
}

#[derive(Subcommand)]
enum SignTestCmd {
    /// Generate a fresh Ed25519 keypair: prints "<priv_hex64> <pub_hex64>"
    Keygen,
    /// Derive 64-hex lowercase verifying pubkey from 64-hex signing key
    Pubkey {
        #[arg(long)]
        sk: String,
    },
    /// Sign a member/account request and print 128-hex signature
    SignMember {
        #[arg(long)]
        sk: String,
        #[arg(long)]
        method: String,
        #[arg(long, default_value = "")]
        channel: String,
        #[arg(long, default_value = "")]
        media_id: String,
        #[arg(long)]
        ts: i64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        body_file: Option<PathBuf>,
    },
    /// Sign an admin request (PUT_MEMBERS, STATUS, PUT_ADMIN_CONFIG, PUT_REVOKE) and print 128-hex signature
    SignAdmin {
        #[arg(long)]
        sk: String,
        #[arg(long)]
        action: String,
        #[arg(long, default_value = "")]
        channel: String,
        #[arg(long)]
        ts: i64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        body_file: Option<PathBuf>,
    },
    /// Generate signed SyncRevocationNotice JSON
    SignRevokeNotice {
        #[arg(long)]
        sk: String,
        #[arg(long)]
        write_url: String,
        #[arg(long)]
        issued: u64,
        #[arg(long)]
        effective: u64,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        rep_write: Option<String>,
        #[arg(long)]
        rep_read: Option<String>,
        #[arg(long)]
        rep_pub: Option<String>,
    },
    /// Solve a PoW challenge and print the numeric nonce
    SolvePow {
        #[arg(long)]
        challenge: String,
        #[arg(long)]
        bits: u8,
    },
    /// Generate signed LockDelegation JSON payload for PUT ?lock_delegate
    SignLockDelegate {
        #[arg(long)]
        sk: String,
        #[arg(long)]
        lock_pub: String,
        #[arg(long)]
        write_url: String,
        #[arg(long)]
        read_url: String,
        #[arg(long)]
        issued: u64,
    },
    /// Generate complete valid AnchorManifest + 701B LockEntry batch JSON for blackbox HTTP tests
    MakeLockSample {
        #[arg(long)]
        lock_pub: String,
        #[arg(long)]
        admin_pub: String,
        #[arg(long)]
        admin_sk: Option<String>,
        #[arg(long)]
        quarter: u16,
        #[arg(long)]
        ticket_json: Option<PathBuf>,
        #[arg(long)]
        receipt_json: Option<PathBuf>,
        #[arg(long)]
        manifest_json: Option<PathBuf>,
        #[arg(long)]
        anchor_tag: Option<String>,
        #[arg(long, default_value_t = 8)]
        pow_bits: u32,
        #[arg(long)]
        variant: String,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let exit_code = match cli.command {
        Commands::Serve { config, bind } => run_serve(config, bind).await,
        Commands::HashToken {
            token,
            stdin,
            sha256,
        } => run_hash_token(token, stdin, sha256),
        Commands::CheckConfig { config, print_bind } => run_check_config(config, print_bind),
        Commands::GenerateConfig {
            mode,
            admin_pubkey,
            public_url,
            bind,
            data_dir,
        } => run_generate_config(mode, admin_pubkey, public_url, bind, data_dir),
        Commands::SignTest { action } => run_sign_test(action),
        Commands::LockGc { config, now_secs } => run_lock_gc(config, now_secs),
        Commands::AdminKeygen { out_key } => admin_cli::run_admin_keygen(out_key),
        Commands::ActivateLock { url, sk_file } => admin_cli::run_activate_lock(url, sk_file).await,
        Commands::VerifyRelease {
            manifest,
            arch,
            file,
            docker,
            current_version,
            min_seq,
            allow_same_version,
            pubkey,
            backup_pubkey,
        } => update::run_verify_release_cli(
            manifest,
            arch,
            file,
            docker,
            current_version,
            min_seq,
            allow_same_version,
            pubkey,
            backup_pubkey,
        ),
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

async fn run_serve(config_opt: Option<PathBuf>, bind_override: Option<String>) -> i32 {
    let config_path = config_opt
        .or_else(|| std::env::var_os("HUMOCO_SYNC_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config.toml"));
    let mut cfg = match Config::load_from_path(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            return 1;
        }
    };
    if let Some(b) = bind_override {
        cfg.server.bind = b;
    }
    log_startup_config_warnings(&cfg);

    let bind_addr: SocketAddr = match cfg.server.bind.parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Invalid bind address '{}': {}", cfg.server.bind, e);
            return 1;
        }
    };

    let state = match AppState::from_config(cfg.clone()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Database initialization error: {}", e);
            return 1;
        }
    };
    log_startup_lock_state_warnings(&cfg, &state.db);

    let maint_state = state.clone();
    tokio::spawn(async move {
        // Run one initial notification baseline/check shortly after startup so
        // `last_report_period` is initialized and any already-frozen buckets alert immediately.
        let init_state = maint_state.clone();
        notifier::run_notification_pass(&init_state, unix_now()).await;
        update::run_update_check_pass(&init_state, unix_now(), false).await;

        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // consume immediate first tick; next tick fires in 1 hour

        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let st = maint_state.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        st.run_maintenance_tracked(unix_now())
                    })
                    .await;
                    match res {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => error!(error = %e, "Background maintenance pass failed"),
                        Err(e) => error!(error = %e, "Background maintenance task panicked"),
                    }
                    notifier::run_notification_pass(&maint_state, unix_now()).await;
                    update::run_update_check_pass(&maint_state, unix_now(), false).await;
                }
                _ = maint_state.alert_notify.notified() => {
                    // Coalesce bursts of Self-Freeze events into a single notification pass.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    notifier::run_notification_pass(&maint_state, unix_now()).await;
                }
            }
        }
    });

    let app = build_router(state);
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {}: {}", bind_addr, e);
            return 1;
        }
    };

    info!(
        bind = %bind_addr,
        public_base_url = %cfg.server.public_base_url,
        enable_admin_app = cfg.mode.enable_admin_app,
        enable_public_registration = cfg.mode.enable_public_registration,
        "human-money-postbox listening"
    );

    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        error!(error = %e, "HTTP server terminated with error");
        return 1;
    }
    0
}

fn log_startup_config_warnings(cfg: &Config) {
    if cfg.mode.enable_public_registration
        && cfg.gate_enabled("pow")
        && cfg.security.pow_difficulty_bits >= 28
    {
        tracing::warn!(
            pow_difficulty_bits = cfg.security.pow_difficulty_bits,
            "security.pow_difficulty_bits >= 28 is hard-rejected by human-money-app clients"
        );
    }
    if cfg.mode.enable_public_registration
        && cfg.mode.registration_gates.iter().any(|g| g == "email")
        && (!cfg.email.enabled || cfg.email.transport == "log")
    {
        tracing::warn!(
            email_enabled = cfg.email.enabled,
            email_transport = %cfg.email.transport,
            "registration_gates includes 'email' but email delivery is disabled or using 'log' transport"
        );
    }
    if cfg.email.enabled && cfg.email.transport == "sendmail" {
        tracing::warn!(
            "email.transport='sendmail' (postdrop SGID) may fail under hardened systemd (NoNewPrivileges=true / RestrictSUIDSGID=true); loopback SMTP (127.0.0.1:25) is recommended"
        );
    }
    if !cfg.mode.enable_admin_app
        && cfg.mode.enable_public_registration
        && cfg.storage.max_free_pool_mb.saturating_mul(2) < cfg.storage.max_total_storage_mb
    {
        tracing::warn!(
            max_free_pool_mb = cfg.storage.max_free_pool_mb,
            max_total_storage_mb = cfg.storage.max_total_storage_mb,
            "Public-only mode: storage.max_free_pool_mb is less than half of storage.max_total_storage_mb"
        );
    }
}

fn log_startup_lock_state_warnings(cfg: &Config, db: &SyncDb) {
    if !cfg.lock.enabled {
        return;
    }
    let expected_write_url = format!(
        "{}/sync.php",
        cfg.server.public_base_url.trim_end_matches('/')
    );
    let expected_read_url = cfg.read_url();
    let current_lock_pub = db.lock_pubkey_hex().unwrap_or_default();
    let del = match db.get_lock_delegation() {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to read lock.delegation state during startup check");
            return;
        }
    };
    let del_admin_hex = del.as_ref().map(|d| hex::encode(d.admin_pub));
    let del_lock_hex = del.as_ref().map(|d| hex::encode(d.lock_pub));
    let del_tuple = del
        .as_ref()
        .zip(del_admin_hex.as_deref())
        .zip(del_lock_hex.as_deref())
        .map(|((d, a), l)| (a, l, d.write_url.as_str(), d.read_url.as_str()));
    let effective_admin = db.effective_admin_pubkey(cfg).unwrap_or_default();
    match human_money_postbox::admin_cli::evaluate_delegation_health(
        &effective_admin,
        &current_lock_pub,
        &expected_write_url,
        &expected_read_url,
        del_tuple,
    ) {
        human_money_postbox::admin_cli::DelegationHealth::AdminPubkeyMissing => {
            tracing::warn!(
                write_url = %expected_write_url,
                "lock.enabled=true but server.admin_pubkey is empty — clients will reject online voucher protection as unverified. Open /admin for guided 1-time browser activation, or run `human-money-postbox admin-keygen`, add admin_pubkey to config.toml, restart, then run `human-money-postbox activate-lock --url {}`.",
                expected_write_url
            );
        }
        human_money_postbox::admin_cli::DelegationHealth::Missing => {
            tracing::warn!(
                write_url = %expected_write_url,
                "lock.enabled=true but lock.delegation is missing — clients will reject online voucher protection as unverified. Run `human-money-postbox activate-lock --url {}` (or pair via Human Money App -> Settings -> Own Postbox).",
                expected_write_url
            );
        }
        human_money_postbox::admin_cli::DelegationHealth::KeyMismatch => {
            tracing::warn!(
                write_url = %expected_write_url,
                "lock.delegation keys do not match current server.admin_pubkey or lock_pub — clients will reject online voucher protection as unverified. Re-run `human-money-postbox activate-lock --url {}`.",
                expected_write_url
            );
        }
        human_money_postbox::admin_cli::DelegationHealth::UrlMismatch => {
            if let Some(d) = del.as_ref() {
                tracing::warn!(
                    delegated_write_url = %d.write_url,
                    expected_write_url = %expected_write_url,
                    delegated_read_url = %d.read_url,
                    expected_read_url = %expected_read_url,
                    "lock.delegation URLs do not match current public_base_url/read_url — clients will reject online voucher protection as unverified. Re-run `human-money-postbox activate-lock --url {}`.",
                    expected_write_url
                );
            }
        }
        human_money_postbox::admin_cli::DelegationHealth::Ok => {}
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    info!("Shutdown signal received, draining server");
}

fn run_hash_token(token_opt: Option<String>, from_stdin: bool, use_sha256: bool) -> i32 {
    if token_opt.is_some() && from_stdin {
        eprintln!("Cannot pass both --token and --stdin");
        return 1;
    }
    let mut generated = false;
    let raw_owned: zeroize::Zeroizing<String> = if from_stdin {
        use std::io::BufRead;
        let mut buf = zeroize::Zeroizing::new(String::new());
        if let Err(e) = std::io::stdin().lock().read_line(&mut buf) {
            eprintln!("Failed to read token from stdin: {}", e);
            return 1;
        }
        buf
    } else if let Some(t) = token_opt {
        zeroize::Zeroizing::new(t)
    } else {
        generated = true;
        zeroize::Zeroizing::new(random_hex(32))
    };
    let raw = raw_owned.trim();
    if raw.is_empty() {
        eprintln!("Token cannot be empty");
        return 1;
    }
    if generated {
        println!("GENERATED_RAW_TOKEN={}", raw);
    }
    if use_sha256 {
        println!("sha256:{}", sha256_hex(raw.as_bytes()));
        0
    } else {
        match hash_admin_token(raw) {
            Ok(h) => {
                println!("{}", h);
                0
            }
            Err(e) => {
                eprintln!("{}", e);
                1
            }
        }
    }
}

fn format_loopback_health_bind(bind_str: &str) -> Result<String, String> {
    let addr: SocketAddr = bind_str
        .trim()
        .parse()
        .map_err(|e| format!("Invalid bind address '{}': {}", bind_str, e))?;
    let host_port = match addr {
        SocketAddr::V4(v4) => {
            let ip = if v4.ip().is_unspecified() {
                std::net::Ipv4Addr::LOCALHOST
            } else {
                *v4.ip()
            };
            format!("{}:{}", ip, v4.port())
        }
        SocketAddr::V6(v6) => {
            let ip = if v6.ip().is_unspecified() {
                std::net::Ipv6Addr::LOCALHOST
            } else {
                *v6.ip()
            };
            format!("[{}]:{}", ip, v6.port())
        }
    };
    Ok(host_port)
}

fn run_check_config(config_opt: Option<PathBuf>, print_bind: bool) -> i32 {
    let config_path = config_opt
        .or_else(|| std::env::var_os("HUMOCO_SYNC_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config.toml"));
    match Config::load_from_path(&config_path) {
        Ok(cfg) => {
            if print_bind {
                match format_loopback_health_bind(&cfg.server.bind) {
                    Ok(hp) => {
                        println!("{}", hp);
                        0
                    }
                    Err(e) => {
                        eprintln!("Configuration error: {}", e);
                        1
                    }
                }
            } else {
                println!("Configuration OK: {}", config_path.display());
                0
            }
        }
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            1
        }
    }
}

fn run_generate_config(
    mode: ConfigPreset,
    admin_pubkey: String,
    public_url: String,
    bind: String,
    data_dir: Option<String>,
) -> i32 {
    let mut cfg = Config::default();
    cfg.server.bind = bind.trim().to_string();
    cfg.server.public_base_url = public_url;
    cfg.server.admin_pubkey = admin_pubkey;
    if let Some(dir) = data_dir {
        cfg.server.data_dir = dir;
    }
    match mode {
        ConfigPreset::Friends => {
            cfg.mode.enable_admin_app = true;
            cfg.mode.enable_public_registration = false;
        }
        ConfigPreset::Public => {
            cfg.mode.enable_admin_app = false;
            cfg.mode.enable_public_registration = true;
        }
        ConfigPreset::Hybrid => {
            cfg.mode.enable_admin_app = true;
            cfg.mode.enable_public_registration = true;
        }
    }
    cfg.normalize();

    let validation_res = if cfg.mode.enable_admin_app && cfg.server.admin_pubkey.is_empty() {
        let mut check_cfg = cfg.clone();
        check_cfg.server.admin_pubkey = "0".repeat(64);
        check_cfg.validate()
    } else {
        cfg.validate()
    };
    if let Err(e) = validation_res {
        eprintln!("Invalid config arguments: {}", e);
        return 1;
    }

    match toml::to_string_pretty(&cfg) {
        Ok(mut s) => {
            if cfg.server.admin_pubkey.is_empty() {
                s = s.replace(
                    "admin_pubkey = \"\"",
                    "# NOTE: Required to sign lock.delegation for online voucher protection.\n# Generate with: human-money-postbox admin-keygen --out-key admin.key\nadmin_pubkey = \"\"",
                );
                eprintln!(
                    "NOTE: server.admin_pubkey is empty. For online voucher protection (lock delegation), run:\n  1. human-money-postbox admin-keygen --out-key admin.key\n  2. Put the printed admin_pubkey into config.toml under [server]\n  3. After starting the server: human-money-postbox activate-lock --url {} --sk-file admin.key",
                    cfg.server.public_base_url.trim_end_matches('/')
                );
            }
            println!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("Failed to serialize default config: {}", e);
            1
        }
    }
}

fn parse_sk(hex_sk: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(hex_sk.trim()).map_err(|_| "Invalid sk hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Secret key must be 32 bytes (64 hex chars)".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

fn read_body_bytes(path_opt: Option<PathBuf>) -> Result<Vec<u8>, String> {
    match path_opt {
        Some(p) => fs::read(&p).map_err(|e| format!("Failed to read {}: {}", p.display(), e)),
        None => Ok(Vec::new()),
    }
}

fn run_sign_test(cmd: SignTestCmd) -> i32 {
    match cmd {
        SignTestCmd::Keygen => {
            let sk = SigningKey::generate(&mut OsRng);
            let vk = sk.verifying_key();
            println!(
                "{} {}",
                hex::encode(sk.to_bytes()),
                hex::encode(vk.as_bytes())
            );
            0
        }
        SignTestCmd::Pubkey { sk } => match parse_sk(&sk) {
            Ok(k) => {
                println!("{}", hex::encode(k.verifying_key().to_bytes()));
                0
            }
            Err(e) => {
                eprintln!("{}", e);
                1
            }
        },
        SignTestCmd::SignMember {
            sk,
            method,
            channel,
            media_id,
            ts,
            nonce,
            body_file,
        } => {
            let sk = match parse_sk(&sk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let msg = if method == "DELETE_ACCOUNT" {
                format_delete_account_message(ts, &nonce)
            } else {
                let body = match read_body_bytes(body_file) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("{}", e);
                        return 1;
                    }
                };
                let body_hash = sha256_hex(&body);
                let target = if channel == "media" {
                    if media_id.is_empty() {
                        "media".to_string()
                    } else {
                        format!("media:{}", media_id.to_ascii_lowercase())
                    }
                } else {
                    channel
                };
                parse_member_message(&method, &target, ts, &nonce, &body_hash)
            };
            let sig = sk.sign(msg.as_bytes());
            println!("{}", hex::encode(sig.to_bytes()));
            0
        }
        SignTestCmd::SignAdmin {
            sk,
            action,
            channel,
            ts,
            nonce,
            body_file,
        } => {
            let sk = match parse_sk(&sk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let body = match read_body_bytes(body_file) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let body_hash = sha256_hex(&body);
            let msg = match action.as_str() {
                "PUT_MEMBERS" => format_admin_put_members_message(&channel, ts, &nonce, &body_hash),
                "STATUS" => format_admin_status_message(ts, &nonce),
                "PUT_ADMIN_CONFIG" => format_admin_put_config_message(ts, &nonce, &body_hash),
                "PUT_REVOKE" => format_admin_put_revoke_message(ts, &nonce, &body_hash),
                "PUT_LOCK_DELEGATE" => {
                    format_admin_put_lock_delegate_message(ts, &nonce, &body_hash)
                }
                "POST_LOCK_SELFTEST" => {
                    format_admin_post_lock_selftest_message(ts, &nonce, &body_hash)
                }
                "POST_ADMIN_TEST_MAIL" => {
                    format_admin_post_test_mail_message(ts, &nonce, &body_hash)
                }
                other => {
                    eprintln!("Unsupported admin action '{}'", other);
                    return 1;
                }
            };
            let sig = sk.sign(msg.as_bytes());
            println!("{}", hex::encode(sig.to_bytes()));
            0
        }
        SignTestCmd::SignRevokeNotice {
            sk,
            write_url,
            issued,
            effective,
            reason,
            rep_write,
            rep_read,
            rep_pub,
        } => {
            let sk = match parse_sk(&sk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let drop_pub = hex::encode(sk.verifying_key().as_bytes());
            let replacement = match (rep_write, rep_read, rep_pub) {
                (Some(w), Some(r), Some(p)) => Some(RevocationReplacementTarget {
                    write_url: w,
                    read_url: r,
                    drop_pub: p.to_ascii_lowercase(),
                }),
                _ => None,
            };
            let mut notice = RevocationNotice {
                drop_pub,
                write_url,
                issued_at: issued,
                effective_at: effective,
                reason,
                replacement,
                signature: String::new(),
            };
            let msg = canonical_revocation_message(&notice);
            let sig = sk.sign(msg.as_bytes());
            notice.signature = hex::encode(sig.to_bytes());
            match serde_json::to_string(&notice) {
                Ok(s) => {
                    println!("{}", s);
                    0
                }
                Err(e) => {
                    eprintln!("{}", e);
                    1
                }
            }
        }
        SignTestCmd::SolvePow { challenge, bits } => {
            if bits > 32 {
                eprintln!("PoW bits must be <= 32");
                return 1;
            }
            for n in 0u64.. {
                let mut h = Sha256::new();
                h.update(challenge.trim().as_bytes());
                h.update(b":");
                h.update(n.to_string().as_bytes());
                let digest = h.finalize();
                if leading_zero_bits(&digest) >= bits {
                    println!("{}", n);
                    return 0;
                }
            }
            1
        }
        SignTestCmd::SignLockDelegate {
            sk,
            lock_pub,
            write_url,
            read_url,
            issued,
        } => {
            let sk = match parse_sk(&sk) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let Ok(lock_pub_bytes) = humoco_proto::decode_hex_fixed::<32>(lock_pub.trim()) else {
                eprintln!("Invalid lowercase 64-hex lock_pub");
                return 1;
            };
            let admin_pub_bytes = sk.verifying_key().to_bytes();
            let admin_pub_hex = hex::encode(admin_pub_bytes);
            let msg = format_lock_delegate_signature_message(
                &admin_pub_hex,
                lock_pub.trim(),
                write_url.trim(),
                read_url.trim(),
                issued,
            );
            let sig_bytes = sk.sign(msg.as_bytes()).to_bytes();
            let del = LockDelegation {
                admin_pub: admin_pub_bytes,
                lock_pub: lock_pub_bytes,
                write_url: write_url.trim().to_string(),
                read_url: read_url.trim().to_string(),
                issued_at: issued,
                sig: sig_bytes,
            };
            match serde_json::to_string(&del) {
                Ok(s) => {
                    println!("{}", s);
                    0
                }
                Err(e) => {
                    eprintln!("Serialization failed: {}", e);
                    1
                }
            }
        }
        SignTestCmd::MakeLockSample {
            lock_pub,
            admin_pub,
            admin_sk,
            quarter,
            ticket_json,
            receipt_json,
            manifest_json,
            anchor_tag,
            pow_bits,
            variant,
        } => run_make_lock_sample(MakeLockSampleArgs {
            lock_pub_hex: &lock_pub,
            admin_pub_hex: &admin_pub,
            admin_sk_hex: admin_sk.as_deref(),
            quarter,
            ticket_json_path: ticket_json.as_ref(),
            receipt_json_path: receipt_json.as_ref(),
            manifest_json_path: manifest_json.as_ref(),
            anchor_tag: anchor_tag.as_deref(),
            pow_bits,
            variant: &variant,
        }),
    }
}

struct MakeLockSampleArgs<'a> {
    lock_pub_hex: &'a str,
    admin_pub_hex: &'a str,
    admin_sk_hex: Option<&'a str>,
    quarter: u16,
    ticket_json_path: Option<&'a PathBuf>,
    receipt_json_path: Option<&'a PathBuf>,
    manifest_json_path: Option<&'a PathBuf>,
    anchor_tag: Option<&'a str>,
    pow_bits: u32,
    variant: &'a str,
}

fn derive_sample_creator_sk(anchor_tag: Option<&str>) -> SigningKey {
    match anchor_tag {
        Some(tag) if !tag.is_empty() => {
            let dig: [u8; 32] = Sha256::digest(format!("HUMOCO_TEST_CREATOR_V1:{tag}")).into();
            SigningKey::from_bytes(&dig)
        }
        _ => SigningKey::from_bytes(&[91u8; 32]),
    }
}

fn read_json_value(path: &PathBuf) -> Result<serde_json::Value, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed to parse {}: {e}", path.display()))
}

fn run_make_lock_sample(args: MakeLockSampleArgs<'_>) -> i32 {
    use humoco_proto::{
        compute_root_mig_auth_digest, derive_bucket, derive_slot, derive_slot_file_id,
        hash_pubkey_sha3, solve_lock_pow, AnchorManifest, CausalOutputProof, GenesisTicket,
        LockEntry, LockReceipt, ServerEntry, HOP_ENCRYPTED_PAYLOAD_LEN,
    };

    let Ok(lock_pub) = humoco_proto::decode_hex_fixed::<32>(args.lock_pub_hex.trim()) else {
        eprintln!("Invalid lock_pub");
        return 1;
    };
    let Ok(admin_pub) = humoco_proto::decode_hex_fixed::<32>(args.admin_pub_hex.trim()) else {
        eprintln!("Invalid admin_pub");
        return 1;
    };
    let creator_mig_sk = derive_sample_creator_sk(args.anchor_tag);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();

    let manifest: AnchorManifest = if let Some(m_path) = args.manifest_json_path {
        match read_json_value(m_path).and_then(|v| {
            let inner = v.get("manifest").cloned().unwrap_or(v);
            serde_json::from_value(inner).map_err(|e| e.to_string())
        }) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("manifest error: {e}");
                return 1;
            }
        }
    } else {
        let Some(admin_sk_hex) = args.admin_sk_hex else {
            eprintln!("--admin-sk is required when --manifest-json is not provided");
            return 1;
        };
        let admin_sk = match parse_sk(admin_sk_hex) {
            Ok(sk) => sk,
            Err(e) => {
                eprintln!("Invalid --admin-sk: {e}");
                return 1;
            }
        };
        if admin_sk.verifying_key().to_bytes() != admin_pub {
            eprintln!("--admin-sk does not match --admin-pub");
            return 1;
        }
        let write_url = "https://sync1.example/sync.php".to_string();
        let read_url = "https://sync1.example/data".to_string();
        let locator_issued_at = 1_794_916_800u64;
        let msg = humoco_proto::format_lock_delegate_message(
            &admin_pub,
            &lock_pub,
            &write_url,
            &read_url,
            locator_issued_at,
        );
        let locator_sig = admin_sk.sign(msg.as_bytes()).to_bytes();
        AnchorManifest {
            server: ServerEntry {
                write_url,
                read_url,
                admin_pub,
                lock_pub,
                locator_issued_at,
                locator_sig,
            },
            creator_root_pub: creator_mig_pub,
            issued_at_ms: 1_794_916_800_000,
            retain_until_quarter: args.quarter,
        }
    };
    let anchor_id = match manifest.anchor_id() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("anchor_id error: {e}");
            return 1;
        }
    };

    let variant = args.variant;
    if variant == "anchor_id" {
        println!("{}", hex::encode(anchor_id));
        return 0;
    }

    let bucket = derive_bucket(&anchor_id, &lock_pub);
    if variant == "bucket_info" {
        println!("{} {}", hex::encode(anchor_id), hex::encode(bucket));
        return 0;
    }

    let seq_ds_tag =
        |idx: u32| -> [u8; 32] { Sha256::digest(format!("HUMOCO_SEQ_SLOT:{idx}")).into() };
    let slot0 = derive_slot(&anchor_id, &[0x11; 32]);
    if let Some(idx_s) = variant.strip_prefix("root_slot_seq:") {
        let Ok(idx) = idx_s.parse::<u32>() else {
            eprintln!("Invalid root_slot_seq index");
            return 1;
        };
        println!("{}", hex::encode(derive_slot(&anchor_id, &seq_ds_tag(idx))));
        return 0;
    }
    let chosen_slot = if let Some(idx_s) = variant.strip_prefix("read_path_seq:") {
        let Ok(idx) = idx_s.parse::<u32>() else {
            eprintln!("Invalid read_path_seq index");
            return 1;
        };
        derive_slot(&anchor_id, &seq_ds_tag(idx))
    } else {
        slot0
    };
    if variant == "read_path" || variant.starts_with("read_path_seq:") {
        let q_str = match humoco_proto::format_quarter(manifest.retain_until_quarter) {
            Ok(q) => q,
            Err(e) => {
                eprintln!("Invalid retain_until_quarter: {e}");
                return 1;
            }
        };
        let file_s = derive_slot_file_id(&chosen_slot, &lock_pub);
        println!(
            "locks/{}/{}/{}.lock",
            q_str,
            hex::encode(bucket),
            hex::encode(file_s)
        );
        return 0;
    }

    let Some(ticket_path) = args.ticket_json_path else {
        eprintln!("--ticket-json is required for variant '{variant}'");
        return 1;
    };
    let ticket_val = match read_json_value(ticket_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let ticket_inner = ticket_val.get("ticket").unwrap_or(&ticket_val);
    let ticket: GenesisTicket = match serde_json::from_value(ticket_inner.clone()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("ticket decode error: {e}");
            return 1;
        }
    };

    let known_head_receipt: Option<LockReceipt> = match args.receipt_json_path {
        Some(r_path) => match read_json_value(r_path).and_then(|v| {
            let inner = v
                .get("receipts")
                .and_then(|r| r.as_array())
                .and_then(|a| a.last())
                .cloned()
                .unwrap_or(v);
            serde_json::from_value(inner).map_err(|e| e.to_string())
        }) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("receipt decode error: {e}");
                return 1;
            }
        },
        None => None,
    };

    let genesis_sk = SigningKey::from_bytes(&[92u8; 32]);
    let genesis_pub = genesis_sk.verifying_key().to_bytes();
    let recv1_sk = SigningKey::from_bytes(&[93u8; 32]);
    let recv1_pub = recv1_sk.verifying_key().to_bytes();
    let recv1_hash = hash_pubkey_sha3(&recv1_pub);

    let (target_slot, child0, single_only, child_only) =
        if let Some(idx_s) = variant.strip_prefix("race:") {
            let Ok(idx) = idx_s.parse::<u32>() else {
                eprintln!("Invalid race index");
                return 1;
            };
            let mut c = [0xA0; 32];
            c[..4].copy_from_slice(&idx.to_le_bytes());
            (slot0, c, true, false)
        } else if let Some(idx_s) = variant.strip_prefix("child_of_seq:") {
            let Ok(idx) = idx_s.parse::<u32>() else {
                eprintln!("Invalid child_of_seq index");
                return 1;
            };
            let s = derive_slot(&anchor_id, &seq_ds_tag(idx));
            let mut c = [0xB0; 32];
            c[..4].copy_from_slice(&idx.to_le_bytes());
            (s, c, false, true)
        } else if let Some(idx_s) = variant.strip_prefix("seq:") {
            let Ok(idx) = idx_s.parse::<u32>() else {
                eprintln!("Invalid seq index");
                return 1;
            };
            let s = derive_slot(&anchor_id, &seq_ds_tag(idx));
            let mut c = [0xB0; 32];
            c[..4].copy_from_slice(&idx.to_le_bytes());
            (s, c, true, false)
        } else if variant == "conflict" {
            (slot0, [0x99; 32], true, false)
        } else {
            (slot0, [0x11; 32], false, false)
        };

    let enc0 = [0x55; HOP_ENCRYPTED_PAYLOAD_LEN];
    let mut causal0 = CausalOutputProof {
        anchor_id,
        slot: target_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: child0,
        sender_pubkey: genesis_pub,
        receiver_pubkey_hash: recv1_hash,
        change_pubkey_hash: None,
        encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc0),
        causal_sig: [0u8; 64],
    };
    let causal0_dig = match causal0.digest() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("causal0 digest error: {e}");
            return 1;
        }
    };
    causal0.causal_sig = genesis_sk.sign(&causal0_dig).to_bytes();
    let root_mig_digest = compute_root_mig_auth_digest(&anchor_id, &target_slot, &genesis_pub);
    let root_mig_sig = creator_mig_sk.sign(&root_mig_digest).to_bytes();
    let Some(pow0) = solve_lock_pow(&target_slot, &child0, 0, args.pow_bits, 0, 10_000_000) else {
        eprintln!("pow0 solve failed within attempt limit");
        return 1;
    };
    let entry0 = LockEntry {
        slot: target_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: child0,
        sender_pubkey: genesis_pub,
        receiver_pubkey_hash: recv1_hash,
        change_pubkey_hash: None,
        causal_sig: causal0.causal_sig,
        root_mig_sig: Some(root_mig_sig),
        encrypted_payload: enc0,
        pow_nonce: pow0,
    };

    let entries = if single_only {
        match entry0.to_wire_hex() {
            Ok(h) => vec![h],
            Err(e) => {
                eprintln!("entry0 encode error: {e}");
                return 1;
            }
        }
    } else {
        let slot1 = derive_slot(&anchor_id, &[0x22; 32]);
        let child1 = [0x22; 32];
        let recv2_hash = [0x77; 32];
        let enc1 = [0x66; HOP_ENCRYPTED_PAYLOAD_LEN];
        let mut causal1 = CausalOutputProof {
            anchor_id,
            slot: slot1,
            parent_slot: target_slot,
            output_branch: 0,
            depth: 1,
            child_lock: child1,
            sender_pubkey: recv1_pub,
            receiver_pubkey_hash: recv2_hash,
            change_pubkey_hash: None,
            encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc1),
            causal_sig: [0u8; 64],
        };
        let causal1_dig = match causal1.digest() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("causal1 digest error: {e}");
                return 1;
            }
        };
        causal1.causal_sig = recv1_sk.sign(&causal1_dig).to_bytes();
        let Some(pow1) = solve_lock_pow(&slot1, &child1, 1, args.pow_bits, 0, 10_000_000) else {
            eprintln!("pow1 solve failed within attempt limit");
            return 1;
        };
        let entry1 = LockEntry {
            slot: slot1,
            parent_slot: target_slot,
            output_branch: 0,
            depth: 1,
            child_lock: child1,
            sender_pubkey: recv1_pub,
            receiver_pubkey_hash: recv2_hash,
            change_pubkey_hash: None,
            causal_sig: causal1.causal_sig,
            root_mig_sig: None,
            encrypted_payload: enc1,
            pow_nonce: pow1,
        };
        let (h0, h1) = match (entry0.to_wire_hex(), entry1.to_wire_hex()) {
            (Ok(h0), Ok(h1)) => (h0, h1),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("entry encode error: {e}");
                return 1;
            }
        };
        if child_only {
            vec![h1]
        } else {
            vec![h0, h1]
        }
    };

    let req = serde_json::json!({
        "anchor_id": hex::encode(anchor_id),
        "bucket": hex::encode(bucket),
        "recipient_nonce": hex::encode([0x44; 32]),
        "entries": entries,
        "manifest": manifest,
        "genesis_ticket": ticket,
        "known_head_receipt": known_head_receipt,
    });
    println!("{}", req);
    0
}

fn run_lock_gc(config_opt: Option<PathBuf>, now_secs: u64) -> i32 {
    let config_path = config_opt
        .or_else(|| std::env::var_os("HUMOCO_SYNC_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("config.toml"));
    let cfg = match Config::load_from_path(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            return 1;
        }
    };
    let state = match AppState::from_config(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Database initialization error: {}", e);
            return 1;
        }
    };
    match state.db.run_lock_gc(now_secs) {
        Ok((purged_buckets, purged_inodes)) => {
            println!(
                "purged_buckets={} purged_inodes={}",
                purged_buckets, purged_inodes
            );
            0
        }
        Err(e) => {
            eprintln!("Lock GC failed: {}", e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s08_cli_generate_config_data_dir_validation_and_panic_free_helpers() {
        let valid_pk = "a".repeat(64);
        // 1. README.md generate-config --data-dir CLI flag must parse
        let parsed = Cli::try_parse_from([
            "human-money-postbox",
            "generate-config",
            "--admin-pubkey",
            &valid_pk,
            "--data-dir",
            "d-0000000000000000",
        ]);
        assert!(
            parsed.is_ok(),
            "generate-config must accept --data-dir per README.md"
        );

        // 2. run_generate_config must reject invalid fields rather than emitting broken TOML
        assert_ne!(
            run_generate_config(
                ConfigPreset::Hybrid,
                valid_pk.clone(),
                "https://sync.example.org".to_string(),
                "127.0.0.1:8080".to_string(),
                Some("anchors".to_string()),
            ),
            0
        );
        assert_ne!(
            run_generate_config(
                ConfigPreset::Hybrid,
                valid_pk.clone(),
                "https://".to_string(),
                "127.0.0.1:8080".to_string(),
                None,
            ),
            0
        );
        assert_ne!(
            run_generate_config(
                ConfigPreset::Hybrid,
                "invalid-pk".to_string(),
                "https://sync.example.org".to_string(),
                "127.0.0.1:8080".to_string(),
                None,
            ),
            0
        );
        assert_ne!(
            run_generate_config(
                ConfigPreset::Hybrid,
                valid_pk.clone(),
                "https://sync.example.org".to_string(),
                "not-a-socket".to_string(),
                None,
            ),
            0
        );
        // Empty admin_pubkey template still succeeds
        assert_eq!(
            run_generate_config(
                ConfigPreset::Hybrid,
                String::new(),
                "https://sync.example.org".to_string(),
                "127.0.0.1:8080".to_string(),
                Some("d-0000000000000000".to_string()),
            ),
            0
        );

        // 3. run_make_lock_sample must not panic on invalid quarter=0
        let sample_adm_sk = SigningKey::from_bytes(&[0x22; 32]);
        let sample_adm_pk_hex = hex::encode(sample_adm_sk.verifying_key().to_bytes());
        let sample_adm_sk_hex = hex::encode(sample_adm_sk.to_bytes());
        let rc = run_make_lock_sample(MakeLockSampleArgs {
            lock_pub_hex: &"11".repeat(32),
            admin_pub_hex: &sample_adm_pk_hex,
            admin_sk_hex: Some(&sample_adm_sk_hex),
            quarter: 0,
            ticket_json_path: None,
            receipt_json_path: None,
            manifest_json_path: None,
            anchor_tag: None,
            pow_bits: 8,
            variant: "read_path",
        });
        assert_ne!(
            rc, 0,
            "Invalid quarter=0 must return non-zero without panicking"
        );

        // 4. SolvePow rejects infeasible bit counts instead of spinning indefinitely
        assert_ne!(
            run_sign_test(SignTestCmd::SolvePow {
                challenge: "test".to_string(),
                bits: 40,
            }),
            0
        );
    }
}
