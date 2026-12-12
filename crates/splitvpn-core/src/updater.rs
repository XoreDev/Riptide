//! Cryptographically signed auto-update verification (`Ed25519` via `ring`),
//! dual-key rotation, monotonic downgrade protection, and atomic binary rollback.
//!
//! Security boundaries (hardened against independent security-analyst audit):
//! - Signatures cover a strict domain-separated canonical byte sequence (not
//!   raw JSON text), eliminating parser-differential / whitespace ambiguity.
//! - Monotonic `build_seq` strictly greater than `current_build_seq` blocks
//!   replay and downgrade attacks even with valid historical signatures.
//! - `min_windows_build` is enforced against the host Windows build number.
//! - `release_url` is restricted to printable-ASCII HTTPS under an explicit
//!   owner/repo GitHub Releases prefix, forbidding userinfo, query/fragment,
//!   backslashes, and percent-encoded dot/path escapes.
//! - Staged installer verification walks ALL ancestors for reparse points,
//!   opens the file once, verifies `nNumberOfLinks == 1` & non-reparse via
//!   `GetFileInformationByHandle`, and reads a hard-capped `installer_size + 1`
//!   stream before verifying exact length and SHA-256.
//! - Rollback journals are encrypted & authenticated under the service DPAPI
//!   identity (`rollback.json.dpapi`), filenames are restricted to a fixed
//!   allowlist with single `Component::Normal` validation (blocking drive-letter
//!   and NTFS ADS escapes), and restores use CSPRNG temp files + `create_new` +
//!   `sync_all()` + `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.

use crate::vault;
use crate::win::{self, sha256_hex};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

pub const UPDATE_DOMAIN_SEP: &str = "SPLITVPN-UPDATE-V1";
pub const MAX_INSTALLER_BYTES: u64 = 128 * 1024 * 1024;
pub const ROLLBACK_ALLOWLIST: &[&str] = &["splitvpn-svc.exe", "splitvpn-tray.exe", "splitvpn-ui.exe"];
const ROLLBACK_JOURNAL_FILE: &str = "rollback.json.dpapi";
const ROLLBACK_DPAPI_PURPOSE: &str = "rollback-journal";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub build_seq: u64,
    pub version: String,
    pub channel: String,
    pub installer_sha256: String,
    pub installer_size: u64,
    pub min_windows_build: u32,
    pub windivert_dll_sha256: String,
    pub windivert_sys_sha256: String,
    pub release_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateEnvelope {
    pub manifest: UpdateManifest,
    pub key_id: String,
    /// Base64-encoded 64-byte Ed25519 signature over `manifest.canonical_bytes()`.
    pub signature_b64: String,
}

impl UpdateManifest {
    /// Strict domain-separated canonical serialization for Ed25519 signing.
    /// Rejects embedded newlines/NULs so fields can never collide across lines.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        for field in [
            self.version.as_str(),
            self.channel.as_str(),
            self.installer_sha256.as_str(),
            self.windivert_dll_sha256.as_str(),
            self.windivert_sys_sha256.as_str(),
            self.release_url.as_str(),
        ] {
            if field.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
                bail!("manifest field contains forbidden control characters");
            }
        }
        let text = format!(
            "{UPDATE_DOMAIN_SEP}\nschema={}\nbuild_seq={}\nversion={}\nchannel={}\ninstaller_sha256={}\ninstaller_size={}\nmin_windows_build={}\nwindivert_dll_sha256={}\nwindivert_sys_sha256={}\nrelease_url={}\n",
            self.schema_version,
            self.build_seq,
            self.version,
            self.channel,
            self.installer_sha256.to_ascii_lowercase(),
            self.installer_size,
            self.min_windows_build,
            self.windivert_dll_sha256.to_ascii_lowercase(),
            self.windivert_sys_sha256.to_ascii_lowercase(),
            self.release_url,
        );
        Ok(text.into_bytes())
    }
}

/// Dual-key Ed25519 root trust store supporting seamless key rotation and
/// explicit repository-scoped release URL pinning.
#[derive(Clone, Debug)]
pub struct UpdateTrustStore {
    pub primary_key_id: String,
    pub primary_pubkey: [u8; 32],
    pub next_key: Option<(String, [u8; 32])>,
    /// Exact pinned release URL prefix, e.g. `"https://github.com/org/splitvpn/releases/download/"`.
    pub allowed_release_prefix: String,
}

impl UpdateTrustStore {
    fn key_for_id(&self, key_id: &str) -> Option<&[u8; 32]> {
        if key_id == self.primary_key_id {
            return Some(&self.primary_pubkey);
        }
        if let Some((next_id, pk)) = &self.next_key
            && key_id == next_id
        {
            return Some(pk);
        }
        None
    }

    /// Cryptographically verify an update envelope against pinned Ed25519 keys,
    /// anti-downgrade `current_build_seq`, host `current_windows_build`,
    /// repo-scoped URL origin policy, and size/hash bounds.
    pub fn verify_envelope(
        &self,
        env: &SignedUpdateEnvelope,
        current_build_seq: u64,
        current_windows_build: u32,
        expected_channel: &str,
    ) -> Result<UpdateManifest> {
        let m = &env.manifest;
        if m.schema_version != 1 {
            bail!("unsupported update manifest schema version {}", m.schema_version);
        }
        if m.channel != expected_channel {
            bail!("update channel mismatch (got {}, expected {expected_channel})", m.channel);
        }
        if m.build_seq <= current_build_seq {
            bail!(
                "downgrade or replay rejected: manifest build_seq {} <= current {}",
                m.build_seq,
                current_build_seq
            );
        }
        if current_windows_build < m.min_windows_build {
            bail!(
                "host Windows build {current_windows_build} is below required {}",
                m.min_windows_build
            );
        }
        if m.installer_size == 0 || m.installer_size > MAX_INSTALLER_BYTES {
            bail!("installer size {} out of bounds (1..={MAX_INSTALLER_BYTES})", m.installer_size);
        }
        validate_sha256_hex(&m.installer_sha256, "installer_sha256")?;
        validate_sha256_hex(&m.windivert_dll_sha256, "windivert_dll_sha256")?;
        validate_sha256_hex(&m.windivert_sys_sha256, "windivert_sys_sha256")?;
        validate_release_url(&m.release_url, &self.allowed_release_prefix)?;

        let pubkey = self
            .key_for_id(&env.key_id)
            .ok_or_else(|| anyhow!("untrusted update signing key_id '{}'", env.key_id))?;
        if pubkey.iter().all(|&b| b == 0) {
            bail!("refusing all-zero Ed25519 public key");
        }
        let sig = base64::engine::general_purpose::STANDARD
            .decode(env.signature_b64.trim())
            .context("decode base64 Ed25519 signature")?;
        if sig.len() != 64 {
            bail!("invalid Ed25519 signature length {}", sig.len());
        }
        let msg = m.canonical_bytes()?;
        UnparsedPublicKey::new(&signature::ED25519, pubkey)
            .verify(&msg, &sig)
            .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;

        Ok(m.clone())
    }
}

fn validate_sha256_hex(h: &str, name: &str) -> Result<()> {
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{name} must be a 64-character hex SHA-256 digest");
    }
    Ok(())
}

/// Strictly restrict update download URLs to printable-ASCII HTTPS under an
/// exact repository release prefix, rejecting userinfo, query/fragment strings,
/// backslashes, and percent-encoded traversal/authority escapes.
pub fn validate_release_url(url: &str, allowed_prefix: &str) -> Result<()> {
    if !allowed_prefix.starts_with("https://") || !allowed_prefix.ends_with('/') {
        bail!("invalid trusted release prefix configuration");
    }
    if url.len() > 512 || !url.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        bail!("release_url contains invalid length, whitespace, or non-ASCII bytes");
    }
    if !url.starts_with(allowed_prefix) || url.len() == allowed_prefix.len() {
        bail!("release_url is outside the pinned repository release prefix: {url}");
    }
    let lower = url.to_ascii_lowercase();
    for bad in ["@", "?", "#", "\\", "..", "%2e", "%2f", "%5c", "%40", "%00"] {
        if lower.contains(bad) {
            bail!("release_url contains forbidden token '{bad}'");
        }
    }
    Ok(())
}

/// Verify a staged installer file on disk using a single open handle:
/// - Rejects NTFS reparse points across ALL ancestor directories.
/// - Verifies via `GetFileInformationByHandle` that the open handle is a
///   regular file, not a reparse point, and has `nNumberOfLinks == 1`.
/// - Reads at most `manifest.installer_size + 1` bytes (blocking growth OOM)
///   and verifies exact byte length + SHA-256.
pub fn verify_staged_installer(path: &Path, manifest: &UpdateManifest) -> Result<()> {
    win::reject_reparse_ancestors(path)?;
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let reported_size = win::verify_single_link_regular_file(&file)?;
    if reported_size != manifest.installer_size || reported_size > MAX_INSTALLER_BYTES {
        bail!(
            "staged installer size {reported_size} does not match signed manifest size {}",
            manifest.installer_size
        );
    }
    let mut bytes = Vec::with_capacity(manifest.installer_size as usize);
    file.take(manifest.installer_size + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 != manifest.installer_size {
        bail!(
            "staged installer changed size during read (got {}, expected {})",
            bytes.len(),
            manifest.installer_size
        );
    }
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(&manifest.installer_sha256) {
        bail!(
            "staged installer SHA-256 mismatch (got {actual}, expected {})",
            manifest.installer_sha256
        );
    }
    Ok(())
}

/// Strict rollback filename validation: must be in [`ROLLBACK_ALLOWLIST`],
/// exactly one `Component::Normal` segment, zero `:`, zero control chars, and
/// no trailing dot/space (blocking Windows drive-prefix `C:evil.exe` & ADS escapes).
pub fn validate_rollback_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name.ends_with(['.', ' '])
        || name.bytes().any(|b| b < 0x20 || matches!(b, b':' | b'\\' | b'/'))
    {
        bail!("invalid rollback filename: {name}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => bail!("rollback filename must be a single normal path segment: {name}"),
    }
    if !ROLLBACK_ALLOWLIST.iter().any(|allowed| allowed.eq_ignore_ascii_case(name)) {
        bail!("rollback filename '{name}' is not on the fixed binary allowlist");
    }
    Ok(())
}

fn atomic_write_bytes(dst: &Path, bytes: &[u8]) -> Result<()> {
    win::reject_reparse_ancestors(dst)?;
    let parent = dst.parent().ok_or_else(|| anyhow!("missing parent for {}", dst.display()))?;
    let mut rand_buf = [0u8; 8];
    getrandom::fill(&mut rand_buf).map_err(|e| anyhow!("CSPRNG for atomic rollback temp file: {e}"))?;
    let suffix: String = rand_buf.iter().map(|b| format!("{b:02x}")).collect();
    let name = dst.file_name().and_then(|n| n.to_str()).unwrap_or("bin");
    let tmp = parent.join(format!(".{name}.{suffix}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    if let Err(e) = win::atomic_replace_file(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollbackEntry {
    pub file_name: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollbackJournal {
    pub previous_version: String,
    pub entries: Vec<RollbackEntry>,
}

/// Snapshot allowlisted binaries into `rollback_dir` and persist the SHA-256
/// journal encrypted & authenticated with service DPAPI (`rollback.json.dpapi`).
pub fn create_rollback_snapshot(
    install_dir: &Path,
    rollback_dir: &Path,
    previous_version: &str,
    files: &[&str],
) -> Result<RollbackJournal> {
    win::reject_reparse_ancestors(install_dir)?;
    win::reject_reparse_ancestors(rollback_dir)?;
    std::fs::create_dir_all(rollback_dir)?;
    win::reject_reparse_ancestors(rollback_dir)?;

    let mut entries = Vec::with_capacity(files.len());
    for &name in files {
        validate_rollback_filename(name)?;
        let src = install_dir.join(name);
        win::reject_reparse_ancestors(&src)?;
        let mut f = std::fs::File::open(&src).with_context(|| format!("open {}", src.display()))?;
        let sz = win::verify_single_link_regular_file(&f)?;
        if sz > MAX_INSTALLER_BYTES {
            bail!("binary {} exceeds size limit", src.display());
        }
        let mut bytes = Vec::with_capacity(sz as usize);
        f.read_to_end(&mut bytes)?;
        let digest = sha256_hex(&bytes);
        let dst = rollback_dir.join(name);
        atomic_write_bytes(&dst, &bytes)?;
        entries.push(RollbackEntry { file_name: name.to_string(), sha256: digest });
    }
    let journal = RollbackJournal { previous_version: previous_version.to_string(), entries };
    let json = serde_json::to_vec(&journal)?;
    vault::atomic_write_protected(&rollback_dir.join(ROLLBACK_JOURNAL_FILE), &json, ROLLBACK_DPAPI_PURPOSE)?;
    Ok(journal)
}

/// Restore every allowlisted, DPAPI-authenticated & SHA-256-verified binary
/// from `rollback_dir` back into `install_dir` atomically.
pub fn restore_rollback_snapshot(install_dir: &Path, rollback_dir: &Path) -> Result<Vec<PathBuf>> {
    win::reject_reparse_ancestors(install_dir)?;
    win::reject_reparse_ancestors(rollback_dir)?;
    let journal_path = rollback_dir.join(ROLLBACK_JOURNAL_FILE);
    win::reject_reparse_ancestors(&journal_path)?;
    let raw = vault::read_protected(&journal_path, ROLLBACK_DPAPI_PURPOSE)?
        .ok_or_else(|| anyhow!("missing DPAPI rollback journal {}", journal_path.display()))?;
    let journal: RollbackJournal = serde_json::from_slice(&raw)?;

    let mut restored = Vec::with_capacity(journal.entries.len());
    for e in &journal.entries {
        validate_rollback_filename(&e.file_name)?;
        let src = rollback_dir.join(&e.file_name);
        win::reject_reparse_ancestors(&src)?;
        let mut f = std::fs::File::open(&src)?;
        let sz = win::verify_single_link_regular_file(&f)?;
        if sz > MAX_INSTALLER_BYTES {
            bail!("rollback backup {} exceeds size limit", src.display());
        }
        let mut bytes = Vec::with_capacity(sz as usize);
        f.read_to_end(&mut bytes)?;
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(&e.sha256) {
            bail!("rollback backup corrupted for {}", e.file_name);
        }
        let dst = install_dir.join(&e.file_name);
        atomic_write_bytes(&dst, &bytes)?;
        restored.push(dst);
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const PREFIX: &str = "https://github.com/owner/splitvpn/releases/download/";

    fn keypair_from_seed(seed: [u8; 32]) -> (Ed25519KeyPair, [u8; 32]) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pk)
    }

    fn sign_manifest(kp: &Ed25519KeyPair, key_id: &str, m: UpdateManifest) -> SignedUpdateEnvelope {
        let msg = m.canonical_bytes().unwrap();
        let sig = kp.sign(&msg);
        SignedUpdateEnvelope {
            manifest: m,
            key_id: key_id.into(),
            signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        }
    }

    fn sample_manifest(build_seq: u64, payload: &[u8]) -> UpdateManifest {
        UpdateManifest {
            schema_version: 1,
            build_seq,
            version: "0.2.1".into(),
            channel: "stable".into(),
            installer_sha256: sha256_hex(payload),
            installer_size: payload.len() as u64,
            min_windows_build: 19045,
            windivert_dll_sha256: win::WINDIVERT_DLL_SHA256.into(),
            windivert_sys_sha256: win::WINDIVERT_SYS_SHA256.into(),
            release_url: format!("{PREFIX}v0.2.1/SplitVPN-0.2.1-x64-Setup.exe"),
        }
    }

    #[test]
    fn verifies_signed_update_enforces_downgrade_winbuild_repo_scope_and_rotation() {
        let (kp1, pk1) = keypair_from_seed([0x11; 32]);
        let (kp2, pk2) = keypair_from_seed([0x22; 32]);
        let (kp_evil, _) = keypair_from_seed([0x99; 32]);
        let store = UpdateTrustStore {
            primary_key_id: "root-2026".into(),
            primary_pubkey: pk1,
            next_key: Some(("root-2027".into(), pk2)),
            allowed_release_prefix: PREFIX.into(),
        };

        let installer = b"fake-signed-installer-payload-bytes";
        let env1 = sign_manifest(&kp1, "root-2026", sample_manifest(10, installer));
        assert!(store.verify_envelope(&env1, 9, 22631, "stable").is_ok());

        // Host Windows build below min_windows_build rejected.
        assert!(store.verify_envelope(&env1, 9, 17763, "stable").is_err());

        // Downgrade / replay rejected even with valid signature.
        assert!(store.verify_envelope(&env1, 10, 22631, "stable").is_err());

        // Single-field tamper rejected.
        let mut tampered = env1.clone();
        tampered.manifest.build_seq = 11;
        assert!(store.verify_envelope(&tampered, 9, 22631, "stable").is_err());

        // Dual-key rotation succeeds with next_key; untrusted key fails.
        let env2 = sign_manifest(&kp2, "root-2027", sample_manifest(12, installer));
        assert!(store.verify_envelope(&env2, 10, 22631, "stable").is_ok());
        let env_evil = sign_manifest(&kp_evil, "root-2026", sample_manifest(12, installer));
        assert!(store.verify_envelope(&env_evil, 10, 22631, "stable").is_err());

        // Different GitHub repo, query string, or percent-encoded traversal rejected.
        for bad in [
            "https://github.com/attacker/splitvpn/releases/download/v0.2.1/evil.exe",
            "https://github.com/owner/splitvpn/releases/download/v0.2.1/a.exe?redir=1",
            "https://github.com/owner/splitvpn/releases/download/%2e%2e/evil.exe",
            "http://github.com/owner/splitvpn/releases/download/v0.2.1/a.exe",
        ] {
            let mut m = sample_manifest(13, installer);
            m.release_url = bad.into();
            let env = sign_manifest(&kp1, "root-2026", m);
            assert!(store.verify_envelope(&env, 10, 22631, "stable").is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn rollback_filename_validator_blocks_drive_prefix_ads_and_unlisted_names() {
        assert!(validate_rollback_filename("splitvpn-svc.exe").is_ok());
        assert!(validate_rollback_filename("C:splitvpn-svc.exe").is_err());
        assert!(validate_rollback_filename("splitvpn-svc.exe:ads").is_err());
        assert!(validate_rollback_filename("rollback.json").is_err());
        assert!(validate_rollback_filename("evil.dll").is_err());
        assert!(validate_rollback_filename("..\\splitvpn-svc.exe").is_err());
    }

    #[test]
    fn verifies_staged_installer_and_dpapi_authenticated_rollback_round_trip() {
        let base = std::env::temp_dir().join(format!("splitvpn-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let install_dir = base.join("install");
        let rollback_dir = base.join("rollback");
        std::fs::create_dir_all(&install_dir).unwrap();

        let orig_svc = b"original-splitvpn-svc-v0.2.0";
        std::fs::write(install_dir.join("splitvpn-svc.exe"), orig_svc).unwrap();
        let staged = base.join("SplitVPN-0.2.1-x64-Setup.exe");
        let new_installer = b"verified-installer-v0.2.1";
        std::fs::write(&staged, new_installer).unwrap();

        let m = sample_manifest(20, new_installer);
        verify_staged_installer(&staged, &m).unwrap();

        create_rollback_snapshot(&install_dir, &rollback_dir, "0.2.0", &["splitvpn-svc.exe"]).unwrap();
        // DPAPI journal must exist and reject raw JSON tampering.
        assert!(rollback_dir.join(ROLLBACK_JOURNAL_FILE).exists());
        std::fs::write(install_dir.join("splitvpn-svc.exe"), b"broken-v0.2.1").unwrap();
        restore_rollback_snapshot(&install_dir, &rollback_dir).unwrap();
        assert_eq!(std::fs::read(install_dir.join("splitvpn-svc.exe")).unwrap(), orig_svc);

        // Tampering with DPAPI rollback journal must fail closed.
        let jp = rollback_dir.join(ROLLBACK_JOURNAL_FILE);
        let mut bytes = std::fs::read(&jp).unwrap();
        bytes[0] ^= 0xFF;
        std::fs::write(&jp, bytes).unwrap();
        assert!(restore_rollback_snapshot(&install_dir, &rollback_dir).is_err());

        std::fs::remove_dir_all(&base).ok();
    }
}
