//! Windows DPAPI secret vault, atomic persistence, legacy plaintext migration,
//! and mandatory diagnostic secret redaction.
//!
//! Security design:
//! - Uses `CryptProtectData` / `CryptUnprotectData` (`crypt32.dll`) with
//!   `CRYPTPROTECT_UI_FORBIDDEN` (`0x1`) and domain-separated optional entropy.
//! - Uses the calling account's own DPAPI scope (NOT `CRYPTPROTECT_LOCAL_MACHINE`),
//!   so when `splitvpn-svc` runs as `LocalSystem`, standard users cannot decrypt
//!   stored keys even if they obtain ciphertext bytes.
//! - Refuses NTFS reparse points before writing or migrating secrets.
//! - Atomic persistence: write temp sibling -> `sync_all()` (`FlushFileBuffers`) ->
//!   `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
//! - Legacy migration verifies decrypt round-trip BEFORE zero-wiping and
//!   deleting the plaintext file.

use crate::win;
use anyhow::{bail, Context, Result};
use std::ffi::c_void;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x0000_0001;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

const _: () = assert!(std::mem::size_of::<DataBlob>() == 16);

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        data_descr: *const u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt_struct: *const c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        data_descr: *mut *mut u16,
        optional_entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt_struct: *const c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h: *mut c_void) -> *mut c_void;
    fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
}

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn entropy_for(purpose: &str) -> Vec<u8> {
    let mut e = b"splitvpn-dpapi-vault-v1:".to_vec();
    e.extend_from_slice(purpose.as_bytes());
    e
}

/// Overwrite a byte buffer with zeros using volatile writes so the compiler
/// cannot dead-store eliminate the wipe.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encrypt `plaintext` with Windows DPAPI scoped to the current security
/// identity (e.g., `LocalSystem` in the service) plus domain-separated entropy.
pub fn protect_bytes(plaintext: &[u8], purpose: &str) -> Result<Vec<u8>> {
    let mut entropy = entropy_for(purpose);
    let in_blob = DataBlob { cb_data: plaintext.len() as u32, pb_data: plaintext.as_ptr() as *mut u8 };
    let ent_blob = DataBlob { cb_data: entropy.len() as u32, pb_data: entropy.as_mut_ptr() };
    let mut out_blob = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            &ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        bail!("CryptProtectData({purpose}) failed: {}", std::io::Error::last_os_error());
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
        let v = slice.to_vec();
        LocalFree(out_blob.pb_data.cast());
        v
    };
    Ok(out)
}

/// Decrypt DPAPI ciphertext previously created with [`protect_bytes`] and the
/// exact same `purpose` entropy tag.
pub fn unprotect_bytes(ciphertext: &[u8], purpose: &str) -> Result<Vec<u8>> {
    if ciphertext.is_empty() {
        bail!("empty DPAPI vault blob");
    }
    let mut entropy = entropy_for(purpose);
    let in_blob = DataBlob { cb_data: ciphertext.len() as u32, pb_data: ciphertext.as_ptr() as *mut u8 };
    let ent_blob = DataBlob { cb_data: entropy.len() as u32, pb_data: entropy.as_mut_ptr() };
    let mut out_blob = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            &ent_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        bail!("CryptUnprotectData({purpose}) failed: {}", std::io::Error::last_os_error());
    }
    let out = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pb_data, out_blob.cb_data as usize);
        let v = slice.to_vec();
        zeroize_bytes(slice);
        LocalFree(out_blob.pb_data.cast());
        v
    };
    Ok(out)
}

/// Atomically encrypt and persist `plaintext` to `dst` via sibling `.tmp` +
/// `FlushFileBuffers` + `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
pub fn atomic_write_protected(dst: &Path, plaintext: &[u8], purpose: &str) -> Result<()> {
    let parent = dst.parent().context("vault path has no parent directory")?;
    if parent.exists() && win::is_reparse_point(parent) {
        bail!("refusing to write vault file into reparse point {}", parent.display());
    }
    if dst.exists() && win::is_reparse_point(dst) {
        bail!("refusing to overwrite reparse point {}", dst.display());
    }
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let ciphertext = protect_bytes(plaintext, purpose)?;

    let mut rand_suffix = [0u8; 4];
    getrandom::fill(&mut rand_suffix).map_err(|e| anyhow::anyhow!("csprng: {e}"))?;
    let tmp_name = format!(
        ".{}.{:08x}.tmp",
        dst.file_name().and_then(|s| s.to_str()).unwrap_or("vault"),
        u32::from_ne_bytes(rand_suffix)
    );
    let tmp = parent.join(tmp_name);
    {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("create temp vault {}", tmp.display()))?;
        f.write_all(&ciphertext)?;
        f.sync_all()?;
    }

    let w_tmp = wide_path(&tmp);
    let w_dst = wide_path(dst);
    let ok = unsafe {
        MoveFileExW(
            w_tmp.as_ptr(),
            w_dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        let _ = std::fs::remove_file(&tmp);
        bail!("MoveFileExW({} -> {}) failed: {err}", tmp.display(), dst.display());
    }
    Ok(())
}

/// Read and decrypt a protected vault file; returns `Ok(None)` if absent.
pub fn read_protected(path: &Path, purpose: &str) -> Result<Option<Vec<u8>>> {
    if !path.exists() {
        return Ok(None);
    }
    if win::is_reparse_point(path) {
        bail!("refusing to read vault reparse point {}", path.display());
    }
    let bytes = std::fs::read(path).with_context(|| format!("read vault {}", path.display()))?;
    unprotect_bytes(&bytes, purpose).map(Some)
}

/// Atomically migrate a legacy plaintext secret file into DPAPI vault storage:
/// 1. Encrypt & flush to `dst_vault`
/// 2. Verify decrypt round-trip matches the original plaintext
/// 3. Zero-overwrite + flush + delete `src_plaintext`
pub fn migrate_plaintext_secret(src_plaintext: &Path, dst_vault: &Path, purpose: &str) -> Result<bool> {
    if !src_plaintext.exists() {
        return Ok(false);
    }
    if win::is_reparse_point(src_plaintext) {
        bail!("refusing to migrate reparse point {}", src_plaintext.display());
    }
    let mut raw = std::fs::read(src_plaintext)
        .with_context(|| format!("read legacy plaintext {}", src_plaintext.display()))?;
    atomic_write_protected(dst_vault, &raw, purpose)?;

    // Verify decrypt round-trip BEFORE deleting legacy plaintext.
    let mut verified = read_protected(dst_vault, purpose)?
        .context("vault file missing immediately after atomic write")?;
    let matches = verified == raw;
    zeroize_bytes(&mut verified);
    if !matches {
        zeroize_bytes(&mut raw);
        bail!("DPAPI vault verification mismatch; legacy file left untouched");
    }

    // Best-effort zero-overwrite before unlinking legacy plaintext file.
    let wipe_len = raw.len();
    zeroize_bytes(&mut raw);
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(src_plaintext) {
        let zeros = vec![0u8; wipe_len];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    std::fs::remove_file(src_plaintext)
        .with_context(|| format!("remove legacy plaintext {}", src_plaintext.display()))?;
    Ok(true)
}

/// Scrub secret material (WireGuard private/preshared keys, WARP access tokens,
/// Bearer headers, mid-line key/token assignments, standalone 44-char base64
/// 32-byte keys, Windows user profile names, SIDs, and raw IPv4 literals) from
/// any diagnostic log or support bundle before export.
pub fn redact_diagnostics(input: &str) -> String {
    let mut out_lines = Vec::new();
    for line in input.lines() {
        let mut s = redact_kv_secrets(line);
        s = redact_bearer_tokens(&s);
        s = redact_windows_users(&s);
        s = redact_base64_keys(&s);
        s = redact_sids(&s);
        s = redact_ipv4_literals(&s);
        out_lines.push(s);
    }
    out_lines.join("\n")
}

fn redact_kv_secrets(line: &str) -> String {
    const KEYS: &[&str] = &["privatekey", "presharedkey", "private_key", "preshared_key", "access_token", "token"];
    let mut out = line.to_string();
    for key in KEYS {
        let mut start = 0usize;
        while start < out.len() {
            let lower = out[start..].to_ascii_lowercase();
            let Some(rel) = lower.find(key) else { break };
            let pos = start + rel;
            // Ensure word boundary before key (not e.g. `tokenizer`)
            let prev_ok = pos == 0 || !out.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after_key = pos + key.len();
            if !prev_ok || after_key >= out.len() {
                start = after_key;
                continue;
            }
            // Skip optional quotes and spaces, then require '=' or ':'
            let rest = &out[after_key..];
            let mut j = 0usize;
            while j < rest.len() && matches!(rest.as_bytes()[j], b'"' | b'\'' | b' ' | b'\t') {
                j += 1;
            }
            if j < rest.len() && matches!(rest.as_bytes()[j], b'=' | b':') {
                let sep = rest.as_bytes()[j] as char;
                j += 1;
                while j < rest.len() && matches!(rest.as_bytes()[j], b' ' | b'\t') {
                    j += 1;
                }
                let val_start = after_key + j;
                let quoted = out.as_bytes().get(val_start).copied().filter(|&b| b == b'"' || b == b'\'');
                let val_end = if let Some(q) = quoted {
                    out[val_start + 1..]
                        .find(q as char)
                        .map(|e| val_start + 1 + e + 1)
                        .unwrap_or(out.len())
                } else {
                    out[val_start..]
                        .find(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '}' | ']'))
                        .map(|e| val_start + e)
                        .unwrap_or(out.len())
                };
                let replacement = if quoted.is_some() { "\"[REDACTED]\"" } else { "[REDACTED]" };
                let prefix = if sep == '=' && pos == 0 {
                    format!("{}= ", &out[..after_key + rest[..j].find('=').unwrap_or(0)])
                } else {
                    out[..val_start].to_string()
                };
                out = format!("{prefix}{replacement}{}", &out[val_end..]);
                start = prefix.len() + replacement.len();
            } else {
                start = after_key;
            }
        }
    }
    out
}

fn redact_bearer_tokens(line: &str) -> String {
    let mut out = line.to_string();
    let mut start = 0usize;
    while start < out.len() {
        let lower = out[start..].to_ascii_lowercase();
        let Some(rel) = lower.find("bearer") else { break };
        let pos = start + rel;
        let after = pos + 6;
        if after < out.len() && matches!(out.as_bytes()[after], b' ' | b'\t') {
            let mut j = after;
            while j < out.len() && matches!(out.as_bytes()[j], b' ' | b'\t') {
                j += 1;
            }
            let end = out[j..]
                .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '}'))
                .map(|e| j + e)
                .unwrap_or(out.len());
            if end > j {
                out.replace_range(j..end, "[REDACTED]");
                start = j + "[REDACTED]".len();
                continue;
            }
        }
        start = after;
    }
    out
}

fn redact_windows_users(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let mut rest = line;
    loop {
        let lower = rest.to_ascii_lowercase();
        let next_bs = lower.find(r"\users\");
        let next_fs = lower.find("/users/");
        let idx = match (next_bs, next_fs) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                result.push_str(rest);
                break;
            }
        };
        result.push_str(&rest[..idx + 7]);
        let after = &rest[idx + 7..];
        match after.find(['\\', '/']) {
            Some(sep) => {
                result.push_str("<user>");
                rest = &after[sep..];
            }
            None => {
                result.push_str("<user>");
                break;
            }
        }
    }
    result
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn redact_base64_keys(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if is_b64_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_b64_char(bytes[i]) {
                i += 1;
            }
            let tok = &line[start..i];
            if tok.len() == 44 && tok.ends_with('=') {
                out.push_str("[REDACTED_KEY]");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_sids(line: &str) -> String {
    let mut out = line.to_string();
    let mut start = 0usize;
    while start < out.len() {
        let Some(rel) = out[start..].find("S-1-") else { break };
        let pos = start + rel;
        let mut end = pos + 4;
        while end < out.len() && (out.as_bytes()[end].is_ascii_digit() || out.as_bytes()[end] == b'-') {
            end += 1;
        }
        if end > pos + 6 {
            out.replace_range(pos..end, "<SID_REDACTED>");
            start = pos + "<SID_REDACTED>".len();
        } else {
            start = end;
        }
    }
    out
}

fn redact_ipv4_literals(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let tok = &line[start..i];
            if let Ok(ip) = tok.parse::<std::net::Ipv4Addr>()
                && !ip.is_loopback()
            {
                out.push_str("<IP_REDACTED>");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_rejects_wrong_purpose_and_tampering() {
        let secret = b"SYNTHETIC_WG_KEY_TEST_00000000000000000000=";
        let ct = protect_bytes(secret, "wg-profile").expect("DPAPI protect");
        assert_ne!(ct.as_slice(), secret);
        assert!(!ct.windows(secret.len()).any(|w| w == secret));

        let pt = unprotect_bytes(&ct, "wg-profile").expect("DPAPI unprotect");
        assert_eq!(pt.as_slice(), secret);

        // Wrong purpose entropy MUST fail decryption.
        assert!(unprotect_bytes(&ct, "warp-account").is_err());

        // Tampered ciphertext MUST fail integrity check.
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(unprotect_bytes(&tampered, "wg-profile").is_err());
    }

    #[test]
    fn atomic_migration_encrypts_verifies_and_removes_plaintext() {
        let dir = std::env::temp_dir().join(format!("splitvpn-vault-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let src = dir.join("warp-account.toml");
        let dst = dir.join("vault").join("warp-account.dpapi");
        let synthetic = b"private_key = \"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\"\naccess_token = \"tok-synthetic-999\"\n";
        std::fs::write(&src, synthetic).unwrap();

        let migrated = migrate_plaintext_secret(&src, &dst, "warp-account").unwrap();
        assert!(migrated);
        assert!(!src.exists(), "legacy plaintext file must be deleted after verified migration");
        assert!(dst.exists());

        // Raw file on disk must not contain synthetic secrets.
        let on_disk = std::fs::read(&dst).unwrap();
        assert!(!String::from_utf8_lossy(&on_disk).contains("tok-synthetic-999"));

        let decrypted = read_protected(&dst, "warp-account").unwrap().unwrap();
        assert_eq!(decrypted.as_slice(), synthetic);

        // Second migration call is a clean no-op.
        assert!(!migrate_plaintext_secret(&src, &dst, "warp-account").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostics_redactor_scrubs_keys_tokens_and_usernames() {
        let sample = "\
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
PresharedKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
access_token = \"secret-bearer-token-123\"
path = C:\\Users\\Alice\\AppData\\Local\\Discord\\app-1.0.9267\\Discord.exe
inline key yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk= leaked
";
        let clean = redact_diagnostics(sample);
        assert!(!clean.contains("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="));
        assert!(!clean.contains("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="));
        assert!(!clean.contains("secret-bearer-token-123"));
        assert!(!clean.contains("Alice"));
        assert!(clean.contains(r"C:\Users\<user>\AppData\Local\Discord"));
    }
}
