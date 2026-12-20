// Offline-generated Ed25519 release public keys (`release-v1` + `backup-v1`),
// shared with `human-money-app` under strict domain separation
// (`HUMOCO-POSTBOX-RELEASE-MANIFEST-V1\n` vs. `HUMOCO-RELEASE-MANIFEST-V1\n`).

pub const ACTIVE_RELEASE_KEY_ID: &str = "release-v1";
pub const BACKUP_RELEASE_KEY_ID: &str = "backup-v1";

/// Deterministic dev/test placeholder Ed25519 public key (seed `0x51 * 32`, NEVER valid for releases).
pub const PLACEHOLDER_ACTIVE_RELEASE_PUBKEY_HEX: &str =
    "c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445a";

/// Deterministic dev/test placeholder Ed25519 public key (seed `0x52 * 32`, NEVER valid for releases).
pub const PLACEHOLDER_BACKUP_RELEASE_PUBKEY_HEX: &str =
    "2012cb90ca60e8e5d8daf66e2272d2233e0486d557e8c66141ed8920177d7eb7";

/// Offline-generated Ed25519 release public keys (`release-v1` + `backup-v1`).
pub const ACTIVE_RELEASE_PUBKEY_HEX: &str =
    "4d975f98775d6644f584fa21bceb56f678e15d8cf7035e47b32def1592f984b6";
pub const BACKUP_RELEASE_PUBKEY_HEX: &str =
    "ccf35c4bdf37152be26a777a34734f3b44091371e00d05df167469360afdd4df";

fn is_valid_pubkey_hex(hex_str: &str) -> bool {
    hex_str.len() == 64 && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_release_keys(active_hex: &str, backup_hex: &str) -> Result<(), String> {
    if !is_valid_pubkey_hex(active_hex) || !is_valid_pubkey_hex(backup_hex) {
        return Err(
            "Invalid Ed25519 release public key format (expected 64 hex chars).".to_string(),
        );
    }
    if active_hex.eq_ignore_ascii_case(PLACEHOLDER_ACTIVE_RELEASE_PUBKEY_HEX)
        || backup_hex.eq_ignore_ascii_case(PLACEHOLDER_BACKUP_RELEASE_PUBKEY_HEX)
        || active_hex.eq_ignore_ascii_case(PLACEHOLDER_BACKUP_RELEASE_PUBKEY_HEX)
        || backup_hex.eq_ignore_ascii_case(PLACEHOLDER_ACTIVE_RELEASE_PUBKEY_HEX)
    {
        return Err("Refusing placeholder Ed25519 release public keys.".to_string());
    }
    if active_hex.eq_ignore_ascii_case(backup_hex) {
        return Err("Active and backup release public keys must be distinct.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_in_release_keys_are_valid_and_non_placeholder() {
        assert!(
            validate_release_keys(ACTIVE_RELEASE_PUBKEY_HEX, BACKUP_RELEASE_PUBKEY_HEX).is_ok()
        );
        let placeholder_err = validate_release_keys(
            PLACEHOLDER_ACTIVE_RELEASE_PUBKEY_HEX,
            PLACEHOLDER_BACKUP_RELEASE_PUBKEY_HEX,
        )
        .expect_err("placeholder keys must be rejected");
        assert!(placeholder_err.contains("placeholder"));

        let same_err = validate_release_keys(ACTIVE_RELEASE_PUBKEY_HEX, ACTIVE_RELEASE_PUBKEY_HEX)
            .expect_err("identical active/backup keys must be rejected");
        assert!(same_err.contains("distinct"));
    }
}
