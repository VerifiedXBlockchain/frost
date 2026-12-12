use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::raw::c_char;
use std::ptr;

use frost_secp256k1_tr as frost;
use rand::rngs::OsRng;
use zeroize::{Zeroize, Zeroizing};

// Type aliases for clarity
type ErrorCode = i32;

// Error codes
const SUCCESS: ErrorCode = 0;
const ERROR_NULL_POINTER: ErrorCode = -1;
const ERROR_INVALID_UTF8: ErrorCode = -2;
const ERROR_SERIALIZATION: ErrorCode = -3;
const ERROR_CRYPTO_ERROR: ErrorCode = -4;
const ERROR_INVALID_PARAMETER: ErrorCode = -5;
/// `frost_sign_aggregate_identify`: one or more signature shares do not verify; their holders are named.
const ERROR_INVALID_SIGNATURE_SHARE: ErrorCode = -6;
/// `frost_sign_round1_nonces_bytes`: the caller's buffer is too small for the nonce; the length it needs is given.
const ERROR_BUFFER_TOO_SMALL: ErrorCode = -7;

/// Frees a string allocated by Rust and passed to C#. Its bytes are wiped first, terminator included: some of the
/// strings this library returns hold secrets, and the allocator does not clear what it takes back.
#[no_mangle]
pub extern "C" fn frost_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let mut bytes = CString::from_raw(ptr).into_bytes_with_nul();
            wipe_bytes(&mut bytes);
        }
    }
}

/// Wipes every byte `bytes` owns, its spare capacity included, and leaves it empty. Every buffer of a secret this
/// library releases goes through here.
fn wipe_bytes(bytes: &mut Vec<u8>) {
    bytes.zeroize();
    #[cfg(test)]
    tests::note_wiped(bytes);
}

/// The text of a secret while it is written out. It is wiped when dropped, and when it has to grow the bytes it
/// leaves behind are wiped before they are released (a plain `Vec` or `String` hands them back as they are).
struct SecretText(Vec<u8>);

impl SecretText {
    fn with_capacity(capacity: usize) -> Self {
        SecretText(Vec::with_capacity(capacity))
    }
}

impl io::Write for SecretText {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.capacity() - self.0.len() < buf.len() {
            let needed = self.0.len() + buf.len();
            let mut bigger = Vec::with_capacity(needed.max(self.0.capacity() * 2));
            bigger.extend_from_slice(&self.0);
            wipe_bytes(&mut self.0);
            self.0 = bigger;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

/// A secret as JSON, in text that is wiped when dropped.
fn secret_json<T: serde::Serialize>(value: &T) -> Result<SecretText, ErrorCode> {
    let mut text = SecretText::with_capacity(1024);
    serde_json::to_writer(&mut text, value).map_err(|_| ERROR_SERIALIZATION)?;
    Ok(text)
}

/// A secret's text as a C string for the caller, to be given back to `frost_free_string`. The string is allocated at
/// its final size, so nothing is moved (and left behind) on the way; the text it was copied from is wiped as it drops.
fn secret_c_string(text: SecretText) -> Result<CString, ErrorCode> {
    if text.0.contains(&0) {
        return Err(ERROR_SERIALIZATION);
    }
    let mut bytes = Vec::with_capacity(text.0.len() + 1);
    bytes.extend_from_slice(&text.0);
    bytes.push(0);
    CString::from_vec_with_nul(bytes).map_err(|_| ERROR_SERIALIZATION)
}

/// Wipes a secret C string that is not handed to the caller after all.
fn wipe(secret: CString) {
    let mut bytes = secret.into_bytes_with_nul();
    wipe_bytes(&mut bytes);
}

/// DKG Round 1: Generate commitment
/// 
/// # Parameters
/// - `participant_id`: Unique identifier for this participant (1-based)
/// - `max_signers`: Total number of participants
/// - `min_signers`: Minimum number of signers required (threshold)
/// - `out_commitment`: Output parameter for commitment (JSON string)
/// - `out_secret_package`: Output parameter for secret package (JSON string) 
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_dkg_round1_generate(
    participant_id: u16,
    max_signers: u16,
    min_signers: u16,
    out_commitment: *mut *mut c_char,
    out_secret_package: *mut *mut c_char,
) -> ErrorCode {
    if out_commitment.is_null() || out_secret_package.is_null() {
        return ERROR_NULL_POINTER;
    }

    if participant_id == 0 || max_signers == 0 || min_signers == 0 || min_signers > max_signers {
        return ERROR_INVALID_PARAMETER;
    }

    // Convert to FROST Identifier
    let identifier = match frost::Identifier::try_from(participant_id) {
        Ok(id) => id,
        Err(_) => return ERROR_INVALID_PARAMETER,
    };

    // Call actual FROST DKG part1
    let (secret_package, package) = match frost::keys::dkg::part1(
        identifier,
        max_signers,
        min_signers,
        &mut OsRng,
    ) {
        Ok(result) => result,
        Err(_) => return ERROR_CRYPTO_ERROR,
    };

    // Serialize to JSON
    let commitment_json = match serde_json::to_string(&package) {
        Ok(json) => json,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let c_secret = match secret_json(&secret_package).and_then(secret_c_string) {
        Ok(c) => c,
        Err(code) => return code,
    };

    // Convert to C strings
    match CString::new(commitment_json) {
        Ok(c_commitment) => {
            unsafe {
                *out_commitment = c_commitment.into_raw();
                *out_secret_package = c_secret.into_raw();
            }
            SUCCESS
        }
        Err(_) => {
            wipe(c_secret);
            ERROR_SERIALIZATION
        }
    }
}

/// DKG Round 2: Process commitments and generate shares
/// 
/// # Parameters
/// - `secret_package`: Secret package from Round 1 (JSON string)
/// - `commitments_json`: Array of commitments from all participants (JSON object)
/// - `out_shares_json`: Output parameter for shares to distribute (JSON string)
/// - `out_round2_secret`: Output parameter for Round 2 secret package (JSON string)
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_dkg_round2_generate_shares(
    secret_package: *const c_char,
    commitments_json: *const c_char,
    out_shares_json: *mut *mut c_char,
    out_round2_secret: *mut *mut c_char,
) -> ErrorCode {
    if secret_package.is_null() || commitments_json.is_null() || out_shares_json.is_null() || out_round2_secret.is_null() {
        return ERROR_NULL_POINTER;
    }

    // Parse input strings
    let secret_str = unsafe {
        match CStr::from_ptr(secret_package).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let commitments_str = unsafe {
        match CStr::from_ptr(commitments_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // Deserialize
    let round1_secret: frost::keys::dkg::round1::SecretPackage = match serde_json::from_str(secret_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let round1_packages: BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package> =
        match serde_json::from_str(commitments_str) {
            Ok(pkgs) => pkgs,
            Err(_) => return ERROR_SERIALIZATION,
        };

    // Call actual FROST DKG part2
    let (round2_secret, round2_packages) = match frost::keys::dkg::part2(round1_secret, &round1_packages) {
        Ok(result) => result,
        Err(_) => return ERROR_CRYPTO_ERROR,
    };

    // Serialize outputs. Both are secret: each share is for one other participant only.
    let c_shares = match secret_json(&round2_packages).and_then(secret_c_string) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let c_secret = match secret_json(&round2_secret).and_then(secret_c_string) {
        Ok(c) => c,
        Err(code) => {
            wipe(c_shares);
            return code;
        }
    };

    unsafe {
        *out_shares_json = c_shares.into_raw();
        *out_round2_secret = c_secret.into_raw();
    }
    SUCCESS
}

/// DKG Round 3: Finalize DKG and compute group public key
/// 
/// # Parameters
/// - `round2_secret_package`: Round 2 secret package
/// - `round1_packages_json`: All commitments from Round 1 (JSON object)
/// - `round2_packages_json`: Shares received from other participants (JSON object)
/// - `out_group_pubkey`: Output parameter for group public key (hex string)
/// - `out_key_package`: Output parameter for this participant's key package (JSON)
/// - `out_pubkey_package`: Output parameter for public key package (JSON)
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_dkg_round3_finalize(
    round2_secret_package: *const c_char,
    round1_packages_json: *const c_char,
    round2_packages_json: *const c_char,
    out_group_pubkey: *mut *mut c_char,
    out_key_package: *mut *mut c_char,
    out_pubkey_package: *mut *mut c_char,
) -> ErrorCode {
    if round2_secret_package.is_null()
        || round1_packages_json.is_null()
        || round2_packages_json.is_null()
        || out_group_pubkey.is_null()
        || out_key_package.is_null()
        || out_pubkey_package.is_null()
    {
        return ERROR_NULL_POINTER;
    }

    // Parse input strings
    let round2_secret_str = unsafe {
        match CStr::from_ptr(round2_secret_package).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let round1_str = unsafe {
        match CStr::from_ptr(round1_packages_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let round2_str = unsafe {
        match CStr::from_ptr(round2_packages_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // Deserialize
    let round2_secret: frost::keys::dkg::round2::SecretPackage = match serde_json::from_str(round2_secret_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let round1_packages: BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package> =
        match serde_json::from_str(round1_str) {
            Ok(pkgs) => pkgs,
            Err(_) => return ERROR_SERIALIZATION,
        };

    let round2_packages: BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package> =
        match serde_json::from_str(round2_str) {
            Ok(pkgs) => pkgs,
            Err(_) => return ERROR_SERIALIZATION,
        };

    // Call actual FROST DKG part3
    let (key_package, pubkey_package) =
        match frost::keys::dkg::part3(&round2_secret, &round1_packages, &round2_packages) {
            Ok(result) => result,
            Err(_) => return ERROR_CRYPTO_ERROR,
        };

    // Extract group public key for Taproot address generation
    let group_verifying_key = pubkey_package.verifying_key();
    let pubkey_bytes = match group_verifying_key.serialize() {
        Ok(bytes) => bytes,
        Err(_) => return ERROR_SERIALIZATION,
    };
    let group_pubkey_hex = hex::encode(pubkey_bytes);

    // Serialize key packages
    let pubkey_package_json = match serde_json::to_string(&pubkey_package) {
        Ok(json) => json,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let c_key = match secret_json(&key_package).and_then(secret_c_string) {
        Ok(c) => c,
        Err(code) => return code,
    };

    // Convert to C strings
    match (CString::new(group_pubkey_hex), CString::new(pubkey_package_json)) {
        (Ok(c_pubkey), Ok(c_pubkey_pkg)) => {
            unsafe {
                *out_group_pubkey = c_pubkey.into_raw();
                *out_key_package = c_key.into_raw();
                *out_pubkey_package = c_pubkey_pkg.into_raw();
            }
            SUCCESS
        }
        _ => {
            wipe(c_key);
            ERROR_SERIALIZATION
        }
    }
}

/// Signing Round 1: Generate nonce commitments
/// 
/// # Parameters
/// - `key_package_json`: This participant's key package from DKG (JSON)
/// - `out_nonce_commitment`: Output parameter for nonce commitment (JSON)
/// - `out_nonce_secret`: Output parameter for nonce secret (JSON)
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_sign_round1_nonces(
    key_package_json: *const c_char,
    out_nonce_commitment: *mut *mut c_char,
    out_nonce_secret: *mut *mut c_char,
) -> ErrorCode {
    if key_package_json.is_null() || out_nonce_commitment.is_null() || out_nonce_secret.is_null() {
        return ERROR_NULL_POINTER;
    }

    // Parse input
    let key_str = unsafe {
        match CStr::from_ptr(key_package_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // Deserialize key package
    let key_package: frost::keys::KeyPackage = match serde_json::from_str(key_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    // Generate signing nonces (returns tuple directly, not Result)
    let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut OsRng);

    // Serialize
    let nonce_commitment_json = match serde_json::to_string(&commitments) {
        Ok(json) => json,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let c_secret = match secret_json(&nonces).and_then(secret_c_string) {
        Ok(c) => c,
        Err(code) => return code,
    };

    // Convert to C strings
    match CString::new(nonce_commitment_json) {
        Ok(c_commitment) => {
            unsafe {
                *out_nonce_commitment = c_commitment.into_raw();
                *out_nonce_secret = c_secret.into_raw();
            }
            SUCCESS
        }
        Err(_) => {
            wipe(c_secret);
            ERROR_SERIALIZATION
        }
    }
}

/// Signing Round 1, with the nonce secret as bytes in a buffer the caller owns
///
/// The nonce never crosses as text and is never in memory this library hands out: the caller can pin the buffer,
/// pass it to `frost_sign_round2_signature_bytes`, and wipe it afterwards.
///
/// # Parameters
/// - `key_package_json`: This participant's key package from DKG (JSON)
/// - `out_nonce_commitment`: Output parameter for nonce commitment (JSON)
/// - `nonce_buf`: Caller's buffer for the nonce secret (bytes, not text)
/// - `nonce_buf_len`: Size of `nonce_buf`
/// - `out_nonce_len`: Output parameter for the nonce's length in bytes
///
/// # Returns
/// - 0 on success
/// - `ERROR_BUFFER_TOO_SMALL` (-7) when `nonce_buf_len` is too small: `out_nonce_len` holds the length needed, nothing
///   else is written, and the nonce made for this call is discarded
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_sign_round1_nonces_bytes(
    key_package_json: *const c_char,
    out_nonce_commitment: *mut *mut c_char,
    nonce_buf: *mut u8,
    nonce_buf_len: usize,
    out_nonce_len: *mut usize,
) -> ErrorCode {
    if key_package_json.is_null() || out_nonce_commitment.is_null() || nonce_buf.is_null() || out_nonce_len.is_null() {
        return ERROR_NULL_POINTER;
    }

    let key_str = unsafe {
        match CStr::from_ptr(key_package_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let key_package: frost::keys::KeyPackage = match serde_json::from_str(key_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut OsRng);

    let nonce_bytes = match nonces.serialize() {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => return ERROR_SERIALIZATION,
    };

    if nonce_bytes.len() > nonce_buf_len {
        unsafe {
            *out_nonce_len = nonce_bytes.len();
        }
        return ERROR_BUFFER_TOO_SMALL;
    }

    let c_commitment = match serde_json::to_string(&commitments).map(CString::new) {
        Ok(Ok(c)) => c,
        _ => return ERROR_SERIALIZATION,
    };

    unsafe {
        ptr::copy_nonoverlapping(nonce_bytes.as_ptr(), nonce_buf, nonce_bytes.len());
        *out_nonce_len = nonce_bytes.len();
        *out_nonce_commitment = c_commitment.into_raw();
    }
    SUCCESS
}

/// Signing Round 2: Generate signature share
/// 
/// # Parameters
/// - `key_package_json`: This participant's key package from DKG (JSON)
/// - `nonce_secret_json`: Nonce secret from Round 1 (JSON)
/// - `nonce_commitments_json`: All nonce commitments from participants (JSON object)
/// - `message_hash_hex`: Message hash to sign (32 bytes as hex string)
/// - `out_signature_share`: Output parameter for signature share (JSON)
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_sign_round2_signature(
    key_package_json: *const c_char,
    nonce_secret_json: *const c_char,
    nonce_commitments_json: *const c_char,
    message_hash_hex: *const c_char,
    out_signature_share: *mut *mut c_char,
) -> ErrorCode {
    if key_package_json.is_null()
        || nonce_secret_json.is_null()
        || nonce_commitments_json.is_null()
        || message_hash_hex.is_null()
        || out_signature_share.is_null()
    {
        return ERROR_NULL_POINTER;
    }

    // Parse inputs
    let key_str = unsafe {
        match CStr::from_ptr(key_package_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let nonce_str = unsafe {
        match CStr::from_ptr(nonce_secret_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // The nonce and, below, the key package wipe themselves when they are dropped, on every way out.
    let nonces: frost::round1::SigningNonces = match serde_json::from_str(nonce_str) {
        Ok(n) => n,
        Err(_) => return ERROR_SERIALIZATION,
    };

    sign_round2(key_str, &nonces, nonce_commitments_json, message_hash_hex, out_signature_share)
}

/// Signing Round 2, with the nonce secret as the bytes `frost_sign_round1_nonces_bytes` gave
///
/// # Parameters
/// - `key_package_json`: This participant's key package from DKG (JSON)
/// - `nonce`: Nonce secret from Round 1 (bytes); the caller wipes it after this call
/// - `nonce_len`: Length of `nonce`
/// - `nonce_commitments_json`: All nonce commitments from participants (JSON object)
/// - `message_hash_hex`: Message hash to sign (32 bytes as hex string)
/// - `out_signature_share`: Output parameter for signature share (JSON)
///
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_sign_round2_signature_bytes(
    key_package_json: *const c_char,
    nonce: *const u8,
    nonce_len: usize,
    nonce_commitments_json: *const c_char,
    message_hash_hex: *const c_char,
    out_signature_share: *mut *mut c_char,
) -> ErrorCode {
    if key_package_json.is_null()
        || nonce.is_null()
        || nonce_commitments_json.is_null()
        || message_hash_hex.is_null()
        || out_signature_share.is_null()
    {
        return ERROR_NULL_POINTER;
    }

    let key_str = unsafe {
        match CStr::from_ptr(key_package_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let nonce_bytes = unsafe { std::slice::from_raw_parts(nonce, nonce_len) };
    let nonces = match frost::round1::SigningNonces::deserialize(nonce_bytes) {
        Ok(n) => n,
        Err(_) => return ERROR_SERIALIZATION,
    };

    sign_round2(key_str, &nonces, nonce_commitments_json, message_hash_hex, out_signature_share)
}

/// The rest of Signing Round 2 once the nonce is read. The pointers are checked by the callers.
fn sign_round2(
    key_str: &str,
    nonces: &frost::round1::SigningNonces,
    nonce_commitments_json: *const c_char,
    message_hash_hex: *const c_char,
    out_signature_share: *mut *mut c_char,
) -> ErrorCode {
    let commitments_str = unsafe {
        match CStr::from_ptr(nonce_commitments_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let message_str = unsafe {
        match CStr::from_ptr(message_hash_hex).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // Deserialize
    let key_package: frost::keys::KeyPackage = match serde_json::from_str(key_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    let commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
        match serde_json::from_str(commitments_str) {
            Ok(c) => c,
            Err(_) => return ERROR_SERIALIZATION,
        };

    // Decode message hash
    let message_bytes = match hex::decode(message_str) {
        Ok(bytes) => bytes,
        Err(_) => return ERROR_INVALID_PARAMETER,
    };

    if message_bytes.len() != 32 {
        return ERROR_INVALID_PARAMETER;
    }

    // Create signing package (returns struct directly, not Result)
    let signing_package = frost::SigningPackage::new(commitments, &message_bytes);

    // Generate signature share.
    // The key_package already has one BIP-341 tweak from post_dkg.
    // The current DeriveTaprootAddress (FIND-024) uses the FROST group key directly
    // (no additional tweak), so regular sign() is correct.
    let signature_share = match frost::round2::sign(&signing_package, nonces, &key_package) {
        Ok(share) => share,
        Err(_) => return ERROR_CRYPTO_ERROR,
    };

    // Serialize
    let signature_share_json = match serde_json::to_string(&signature_share) {
        Ok(json) => json,
        Err(_) => return ERROR_SERIALIZATION,
    };

    // Convert to C string
    match CString::new(signature_share_json) {
        Ok(c_share) => {
            unsafe {
                *out_signature_share = c_share.into_raw();
            }
            SUCCESS
        }
        Err(_) => ERROR_SERIALIZATION,
    }
}

/// Aggregate signature shares into final Schnorr signature
/// 
/// # Parameters
/// - `signature_shares_json`: All signature shares from participants (JSON object)
/// - `nonce_commitments_json`: All nonce commitments from Round 1 (JSON object)
/// - `message_hash_hex`: Message hash that was signed (32 bytes as hex string)
/// - `pubkey_package_json`: Public key package from DKG (JSON)
/// - `out_schnorr_signature`: Output parameter for final Schnorr signature (hex string)
/// 
/// # Returns
/// - 0 on success
/// - Negative error code on failure
#[no_mangle]
pub extern "C" fn frost_sign_aggregate(
    signature_shares_json: *const c_char,
    nonce_commitments_json: *const c_char,
    message_hash_hex: *const c_char,
    pubkey_package_json: *const c_char,
    out_schnorr_signature: *mut *mut c_char,
) -> ErrorCode {
    if signature_shares_json.is_null()
        || nonce_commitments_json.is_null()
        || message_hash_hex.is_null()
        || pubkey_package_json.is_null()
        || out_schnorr_signature.is_null()
    {
        return ERROR_NULL_POINTER;
    }

    // Parse inputs
    let shares_str = unsafe {
        match CStr::from_ptr(signature_shares_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let commitments_str = unsafe {
        match CStr::from_ptr(nonce_commitments_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let message_str = unsafe {
        match CStr::from_ptr(message_hash_hex).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    let pubkey_str = unsafe {
        match CStr::from_ptr(pubkey_package_json).to_str() {
            Ok(s) => s,
            Err(_) => return ERROR_INVALID_UTF8,
        }
    };

    // Deserialize
    let signature_shares: BTreeMap<frost::Identifier, frost::round2::SignatureShare> =
        match serde_json::from_str(shares_str) {
            Ok(shares) => shares,
            Err(_) => return ERROR_SERIALIZATION,
        };

    let commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
        match serde_json::from_str(commitments_str) {
            Ok(c) => c,
            Err(_) => return ERROR_SERIALIZATION,
        };

    let pubkey_package: frost::keys::PublicKeyPackage = match serde_json::from_str(pubkey_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };

    // Decode message hash
    let message_bytes = match hex::decode(message_str) {
        Ok(bytes) => bytes,
        Err(_) => return ERROR_INVALID_PARAMETER,
    };

    if message_bytes.len() != 32 {
        return ERROR_INVALID_PARAMETER;
    }

    // Create signing package (returns struct directly, not Result)
    let signing_package = frost::SigningPackage::new(commitments, &message_bytes);

    // Aggregate signature shares into a final Schnorr signature.
    // The key_package already has one BIP-341 tweak from post_dkg.
    // The current DeriveTaprootAddress (FIND-024) uses the FROST group key directly
    // (no additional tweak), so regular aggregate() is correct.
    let group_signature = match frost::aggregate(&signing_package, &signature_shares, &pubkey_package) {
        Ok(sig) => sig,
        Err(_) => return ERROR_CRYPTO_ERROR,
    };

    // Serialize as hex (Schnorr signatures are 64 bytes)
    let sig_bytes = match group_signature.serialize() {
        Ok(bytes) => bytes,
        Err(_) => return ERROR_SERIALIZATION,
    };
    let schnorr_sig_hex = hex::encode(sig_bytes);

    // Convert to C string
    match CString::new(schnorr_sig_hex) {
        Ok(c_sig) => {
            unsafe {
                *out_schnorr_signature = c_sig.into_raw();
            }
            SUCCESS
        }
        Err(_) => ERROR_SERIALIZATION,
    }
}

/// Like `frost_sign_aggregate`, but when shares do not verify it names their holders instead of returning a bare
/// error: every share is checked against its holder's verifying share (`CheaterDetection::AllCheaters`), the call
/// returns `ERROR_INVALID_SIGNATURE_SHARE`, and `out_culprits` receives a JSON array of the holders' identifiers (in
/// the same encoding as the keys of `signature_shares_json`). On success `out_culprits` is left null. A coordinator
/// can then leave those holders out of its next session (RFC 9591, sections 5.4 and 7).
#[no_mangle]
pub extern "C" fn frost_sign_aggregate_identify(
    signature_shares_json: *const c_char,
    nonce_commitments_json: *const c_char,
    message_hash_hex: *const c_char,
    pubkey_package_json: *const c_char,
    out_schnorr_signature: *mut *mut c_char,
    out_culprits: *mut *mut c_char,
) -> ErrorCode {
    if signature_shares_json.is_null()
        || nonce_commitments_json.is_null()
        || message_hash_hex.is_null()
        || pubkey_package_json.is_null()
        || out_schnorr_signature.is_null()
        || out_culprits.is_null()
    {
        return ERROR_NULL_POINTER;
    }
    unsafe {
        *out_culprits = ptr::null_mut();
    }

    let read = |p: *const c_char| unsafe { CStr::from_ptr(p).to_str().map(|s| s.to_owned()) };
    let (shares_str, commitments_str, message_str, pubkey_str) = match (
        read(signature_shares_json),
        read(nonce_commitments_json),
        read(message_hash_hex),
        read(pubkey_package_json),
    ) {
        (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
        _ => return ERROR_INVALID_UTF8,
    };

    let signature_shares: BTreeMap<frost::Identifier, frost::round2::SignatureShare> =
        match serde_json::from_str(&shares_str) {
            Ok(shares) => shares,
            Err(_) => return ERROR_SERIALIZATION,
        };
    let commitments: BTreeMap<frost::Identifier, frost::round1::SigningCommitments> =
        match serde_json::from_str(&commitments_str) {
            Ok(c) => c,
            Err(_) => return ERROR_SERIALIZATION,
        };
    let pubkey_package: frost::keys::PublicKeyPackage = match serde_json::from_str(&pubkey_str) {
        Ok(pkg) => pkg,
        Err(_) => return ERROR_SERIALIZATION,
    };
    let message_bytes = match hex::decode(&message_str) {
        Ok(bytes) if bytes.len() == 32 => bytes,
        _ => return ERROR_INVALID_PARAMETER,
    };

    let signing_package = frost::SigningPackage::new(commitments, &message_bytes);
    let group_signature = match frost_core::aggregate_custom(
        &signing_package,
        &signature_shares,
        &pubkey_package,
        frost_core::CheaterDetection::AllCheaters,
    ) {
        Ok(sig) => sig,
        Err(frost_core::Error::InvalidSignatureShare { culprits }) => {
            let json = match serde_json::to_string(&culprits) {
                Ok(j) => j,
                Err(_) => return ERROR_SERIALIZATION,
            };
            return match CString::new(json) {
                Ok(c) => {
                    unsafe {
                        *out_culprits = c.into_raw();
                    }
                    ERROR_INVALID_SIGNATURE_SHARE
                }
                Err(_) => ERROR_SERIALIZATION,
            };
        }
        Err(_) => return ERROR_CRYPTO_ERROR,
    };

    let sig_bytes = match group_signature.serialize() {
        Ok(bytes) => bytes,
        Err(_) => return ERROR_SERIALIZATION,
    };
    match CString::new(hex::encode(sig_bytes)) {
        Ok(c_sig) => {
            unsafe {
                *out_schnorr_signature = c_sig.into_raw();
            }
            SUCCESS
        }
        Err(_) => ERROR_SERIALIZATION,
    }
}

/// Get library version
#[no_mangle]
pub extern "C" fn frost_get_version(out_version: *mut *mut c_char) -> ErrorCode {
    if out_version.is_null() {
        return ERROR_NULL_POINTER;
    }

    let version = "0.3.0-frost-real";
    match CString::new(version) {
        Ok(c_version) => {
            unsafe {
                *out_version = c_version.into_raw();
            }
            SUCCESS
        }
        Err(_) => ERROR_SERIALIZATION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        /// The buffers wiped on this thread, each as (bytes it owned, whether all of them read zero once wiped).
        static WIPED: RefCell<Vec<(usize, bool)>> = RefCell::new(Vec::new());
    }

    /// Called by `wipe_bytes` after it has wiped and before the buffer is released: reads the bytes it still owns.
    pub(super) fn note_wiped(bytes: &Vec<u8>) {
        let owned = unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.capacity()) };
        let clean = bytes.is_empty() && owned.iter().all(|b| *b == 0);
        WIPED.with(|w| w.borrow_mut().push((bytes.capacity(), clean)));
    }

    fn wiped_since<T>(work: impl FnOnce() -> T) -> (T, Vec<(usize, bool)>) {
        WIPED.with(|w| w.borrow_mut().clear());
        let result = work();
        (result, WIPED.with(|w| w.borrow_mut().drain(..).collect()))
    }

    #[test]
    fn text_a_secret_outgrows_is_wiped_before_it_is_released() {
        use std::io::Write;
        let (text, wiped) = wiped_since(|| {
            let mut text = SecretText::with_capacity(4);
            text.write_all(b"abcd").unwrap();
            text.write_all(b"efgh").unwrap(); // outgrows 4
            text.write_all(b"ijklmnopq").unwrap(); // outgrows 8
            text
        });
        assert_eq!(wiped, vec![(4, true), (8, true)]);
        assert_eq!(text.0, b"abcdefghijklmnopq");
    }

    #[test]
    fn a_secret_text_is_wiped_when_dropped() {
        use std::io::Write;
        let (_, wiped) = wiped_since(|| {
            let mut text = SecretText::with_capacity(16);
            text.write_all(b"secret").unwrap();
        });
        assert_eq!(wiped, vec![(16, true)]);
    }

    #[test]
    fn a_secret_string_is_wiped_with_the_text_it_was_copied_from() {
        use std::io::Write;
        let (c_string, wiped) = wiped_since(|| {
            let mut text = SecretText::with_capacity(16);
            text.write_all(b"secret").unwrap();
            secret_c_string(text).unwrap()
        });
        assert_eq!(wiped, vec![(16, true)]); // the text; the string is still held
        let (_, wiped) = wiped_since(|| wipe(c_string));
        assert_eq!(wiped, vec![(7, true)]);
    }

    #[test]
    fn a_freed_string_is_wiped_whole_terminator_included() {
        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let mut nonce_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(frost_sign_round1_nonces(key_json.as_ptr(), &mut commitment_ptr, &mut nonce_ptr), SUCCESS);
        let length = unsafe { CStr::from_ptr(nonce_ptr).to_bytes().len() };
        let (_, wiped) = wiped_since(|| frost_free_string(nonce_ptr));
        assert_eq!(wiped, vec![(length + 1, true)]);
        let (_, wiped) = wiped_since(|| frost_free_string(ptr::null_mut()));
        assert!(wiped.is_empty());
        frost_free_string(commitment_ptr);
    }

    /// Every secret a call hands out was written in text that is wiped: nothing of it is left in a released buffer.
    #[test]
    fn the_secret_outputs_leave_only_wiped_text_behind() {
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let mut secret_ptr: *mut c_char = ptr::null_mut();
        let (code, wiped) = wiped_since(|| frost_dkg_round1_generate(1, 3, 2, &mut commitment_ptr, &mut secret_ptr));
        assert_eq!(code, SUCCESS);
        assert!(!wiped.is_empty() && wiped.iter().all(|(_, clean)| *clean), "{wiped:?}");
        frost_free_string(commitment_ptr);
        frost_free_string(secret_ptr);

        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let mut nonce_commitment_ptr: *mut c_char = ptr::null_mut();
        let mut nonce_ptr: *mut c_char = ptr::null_mut();
        let (code, wiped) = wiped_since(|| frost_sign_round1_nonces(key_json.as_ptr(), &mut nonce_commitment_ptr, &mut nonce_ptr));
        assert_eq!(code, SUCCESS);
        assert!(!wiped.is_empty() && wiped.iter().all(|(_, clean)| *clean), "{wiped:?}");
        frost_free_string(nonce_commitment_ptr);
        frost_free_string(nonce_ptr);
    }

    #[test]
    fn test_version() {
        let mut version_ptr: *mut c_char = ptr::null_mut();
        let result = frost_get_version(&mut version_ptr as *mut *mut c_char);
        assert_eq!(result, SUCCESS);
        assert!(!version_ptr.is_null());
        
        let version_str = unsafe {
            CStr::from_ptr(version_ptr).to_str().unwrap()
        };
        assert!(version_str.contains("frost-real"));
        
        unsafe {
            frost_free_string(version_ptr);
        }
    }

    #[test]
    fn test_dkg_round1() {
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let mut secret_ptr: *mut c_char = ptr::null_mut();
        
        let result = frost_dkg_round1_generate(
            1,
            3,
            2,
            &mut commitment_ptr as *mut *mut c_char,
            &mut secret_ptr as *mut *mut c_char,
        );
        
        assert_eq!(result, SUCCESS);
        assert!(!commitment_ptr.is_null());
        assert!(!secret_ptr.is_null());
        
        unsafe {
            frost_free_string(commitment_ptr);
            frost_free_string(secret_ptr);
        }
    }

    fn dealer_keys() -> (Vec<(frost::Identifier, frost::keys::KeyPackage)>, frost::keys::PublicKeyPackage) {
        let (shares, pubkeys) =
            frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, &mut OsRng).unwrap();
        let keys = shares
            .into_iter()
            .map(|(id, s)| (id, frost::keys::KeyPackage::try_from(s).unwrap()))
            .collect();
        (keys, pubkeys)
    }

    fn c(v: String) -> CString {
        CString::new(v).unwrap()
    }

    fn take(p: *mut c_char) -> String {
        assert!(!p.is_null());
        let s = unsafe { CStr::from_ptr(p).to_str().unwrap().to_owned() };
        frost_free_string(p);
        s
    }

    #[test]
    fn secret_text_keeps_what_is_written_as_it_grows() {
        use std::io::Write;
        let mut text = SecretText::with_capacity(4);
        let mut expected = Vec::new();
        for i in 0..200u8 {
            let chunk = vec![b'a' + (i % 26); (i as usize % 7) + 1];
            text.write_all(&chunk).unwrap();
            expected.extend_from_slice(&chunk);
        }
        assert_eq!(text.0, expected);
        let c_string = secret_c_string(text).unwrap();
        assert_eq!(c_string.as_bytes(), &expected[..]);
        wipe(c_string);
    }

    #[test]
    fn a_secret_with_a_zero_byte_is_not_made_a_string() {
        use std::io::Write;
        let mut text = SecretText::with_capacity(8);
        text.write_all(b"ab\0cd").unwrap();
        assert_eq!(secret_c_string(text).unwrap_err(), ERROR_SERIALIZATION);
    }

    /// The secret outputs read as they did: what DKG and Round 1 return parses back into the library's own types.
    #[test]
    fn secret_outputs_are_the_same_json() {
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let mut secret_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(frost_dkg_round1_generate(1, 3, 2, &mut commitment_ptr, &mut secret_ptr), SUCCESS);
        let _: frost::keys::dkg::round1::Package = serde_json::from_str(&take(commitment_ptr)).unwrap();
        let _: frost::keys::dkg::round1::SecretPackage = serde_json::from_str(&take(secret_ptr)).unwrap();

        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let mut nonce_commitment_ptr: *mut c_char = ptr::null_mut();
        let mut nonce_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(frost_sign_round1_nonces(key_json.as_ptr(), &mut nonce_commitment_ptr, &mut nonce_ptr), SUCCESS);
        let _: frost::round1::SigningCommitments = serde_json::from_str(&take(nonce_commitment_ptr)).unwrap();
        let _: frost::round1::SigningNonces = serde_json::from_str(&take(nonce_ptr)).unwrap();
    }

    /// A caller may overwrite a returned string in place, keeping its terminator, before giving it back.
    #[test]
    fn a_string_overwritten_by_the_caller_is_freed() {
        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let mut nonce_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(frost_sign_round1_nonces(key_json.as_ptr(), &mut commitment_ptr, &mut nonce_ptr), SUCCESS);
        unsafe {
            let length = CStr::from_ptr(nonce_ptr).to_bytes().len();
            ptr::write_bytes(nonce_ptr as *mut u8, 0x20, length);
        }
        frost_free_string(nonce_ptr);
        frost_free_string(commitment_ptr);
        frost_free_string(ptr::null_mut());
    }

    /// A 2-of-3 signature made with the nonces as bytes in the caller's buffers verifies under the group key.
    #[test]
    fn signing_with_nonces_as_bytes_makes_a_valid_signature() {
        let (keys, pubkeys) = dealer_keys();
        let message = [9u8; 32];
        let message_hex = c(hex::encode(message));
        let signers = &keys[..2];
        let mut nonce_bufs = vec![[0u8; 256]; signers.len()];
        let mut nonce_lens = vec![0usize; signers.len()];
        let mut commitments = BTreeMap::new();
        for (i, (id, key)) in signers.iter().enumerate() {
            let key_json = c(serde_json::to_string(key).unwrap());
            let mut commitment_ptr: *mut c_char = ptr::null_mut();
            let code = frost_sign_round1_nonces_bytes(
                key_json.as_ptr(), &mut commitment_ptr, nonce_bufs[i].as_mut_ptr(), nonce_bufs[i].len(), &mut nonce_lens[i]);
            assert_eq!(code, SUCCESS);
            assert!(nonce_lens[i] > 0 && nonce_lens[i] <= nonce_bufs[i].len());
            let commitment: frost::round1::SigningCommitments = serde_json::from_str(&take(commitment_ptr)).unwrap();
            commitments.insert(*id, commitment);
        }
        let commitments_json = c(serde_json::to_string(&commitments).unwrap());
        let mut sig_shares = BTreeMap::new();
        for (i, (id, key)) in signers.iter().enumerate() {
            let key_json = c(serde_json::to_string(key).unwrap());
            let mut share_ptr: *mut c_char = ptr::null_mut();
            let code = frost_sign_round2_signature_bytes(
                key_json.as_ptr(), nonce_bufs[i].as_ptr(), nonce_lens[i], commitments_json.as_ptr(), message_hex.as_ptr(), &mut share_ptr);
            assert_eq!(code, SUCCESS);
            let share: frost::round2::SignatureShare = serde_json::from_str(&take(share_ptr)).unwrap();
            sig_shares.insert(*id, share);
        }
        let package = frost::SigningPackage::new(commitments, &message);
        let signature = frost::aggregate(&package, &sig_shares, &pubkeys).unwrap();
        assert!(pubkeys.verifying_key().verify(&message, &signature).is_ok());
    }

    #[test]
    fn a_nonce_buffer_too_small_is_refused_with_the_length_needed() {
        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let mut small = [0u8; 8];
        let mut needed = 0usize;
        let mut commitment_ptr: *mut c_char = ptr::null_mut();
        let code = frost_sign_round1_nonces_bytes(key_json.as_ptr(), &mut commitment_ptr, small.as_mut_ptr(), small.len(), &mut needed);
        assert_eq!(code, ERROR_BUFFER_TOO_SMALL);
        assert!(needed > small.len());
        assert!(commitment_ptr.is_null());
        assert_eq!(small, [0u8; 8]);
    }

    #[test]
    fn nonce_bytes_that_are_not_a_nonce_are_refused() {
        let (keys, _) = dealer_keys();
        let key_json = c(serde_json::to_string(&keys[0].1).unwrap());
        let junk = [0xffu8; 40];
        let commitments_json = c("{}".to_string());
        let message_hex = c(hex::encode([1u8; 32]));
        let mut share_ptr: *mut c_char = ptr::null_mut();
        let code = frost_sign_round2_signature_bytes(
            key_json.as_ptr(), junk.as_ptr(), junk.len(), commitments_json.as_ptr(), message_hex.as_ptr(), &mut share_ptr);
        assert_eq!(code, ERROR_SERIALIZATION);
        assert!(share_ptr.is_null());
    }

    /// Signs with a 2-of-3 dealer key. `swap` replaces the share of the given signers with another signer's share:
    /// well-formed, but not theirs.
    fn aggregate_with(swap: &[usize]) -> (ErrorCode, Option<String>, Option<String>, Vec<frost::Identifier>) {
        let mut rng = OsRng;
        let (shares, pubkeys) =
            frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, &mut rng).unwrap();
        let keys: Vec<(frost::Identifier, frost::keys::KeyPackage)> = shares
            .into_iter()
            .map(|(id, s)| (id, frost::keys::KeyPackage::try_from(s).unwrap()))
            .collect();
        let message = [7u8; 32];
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for (id, key) in &keys {
            let (n, c) = frost::round1::commit(key.signing_share(), &mut rng);
            nonces.insert(*id, n);
            commitments.insert(*id, c);
        }
        let package = frost::SigningPackage::new(commitments.clone(), &message);
        let mut sig_shares = BTreeMap::new();
        for (id, key) in &keys {
            sig_shares.insert(*id, frost::round2::sign(&package, &nonces[id], key).unwrap());
        }
        let ids: Vec<frost::Identifier> = keys.iter().map(|(id, _)| *id).collect();
        for &i in swap {
            let other = sig_shares[&ids[(i + 1) % ids.len()]];
            sig_shares.insert(ids[i], other);
        }
        let c = |v: String| CString::new(v).unwrap();
        let shares_json = c(serde_json::to_string(&sig_shares).unwrap());
        let commitments_json = c(serde_json::to_string(&commitments).unwrap());
        let message_hex = c(hex::encode(message));
        let pubkey_json = c(serde_json::to_string(&pubkeys).unwrap());
        let mut sig_ptr: *mut c_char = ptr::null_mut();
        let mut culprits_ptr: *mut c_char = ptr::null_mut();
        let code = frost_sign_aggregate_identify(
            shares_json.as_ptr(),
            commitments_json.as_ptr(),
            message_hex.as_ptr(),
            pubkey_json.as_ptr(),
            &mut sig_ptr,
            &mut culprits_ptr,
        );
        let take = |p: *mut c_char| {
            (!p.is_null()).then(|| {
                let s = unsafe { CStr::from_ptr(p).to_str().unwrap().to_owned() };
                frost_free_string(p);
                s
            })
        };
        (code, take(sig_ptr), take(culprits_ptr), ids)
    }

    #[test]
    fn honest_shares_aggregate_and_name_nobody() {
        let (code, sig, culprits, _) = aggregate_with(&[]);
        assert_eq!(code, SUCCESS);
        assert_eq!(sig.unwrap().len(), 128);
        assert!(culprits.is_none());
    }

    #[test]
    fn a_wrong_share_is_refused_and_its_holder_named() {
        let (code, sig, culprits, ids) = aggregate_with(&[1]);
        assert_eq!(code, ERROR_INVALID_SIGNATURE_SHARE);
        assert!(sig.is_none());
        let named: Vec<frost::Identifier> = serde_json::from_str(&culprits.unwrap()).unwrap();
        assert_eq!(named, vec![ids[1]]);
    }

    #[test]
    fn every_wrong_share_is_named() {
        let (code, _, culprits, ids) = aggregate_with(&[0, 2]);
        assert_eq!(code, ERROR_INVALID_SIGNATURE_SHARE);
        let mut named: Vec<frost::Identifier> = serde_json::from_str(&culprits.unwrap()).unwrap();
        named.sort();
        assert_eq!(named, vec![ids[0], ids[2]]);
    }
}
