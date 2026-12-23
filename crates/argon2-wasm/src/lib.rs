//! Argon2id (RFC 9106) and ML-KEM-1024 (FIPS 203) for the browser. The page passes byte buffers
//! through `eh_alloc` and reads results back from output buffers; no JavaScript glue or bindings are
//! needed. Randomness always comes from the caller (Web Crypto), so every function here is deterministic.

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use libcrux_ml_kem::mlkem1024;

/// Derive an Argon2id tag. Returns 0 on success or a negative error code.
pub fn derive(password: &[u8], salt: &[u8], secret: &[u8], ad: &[u8], m_kib: u32, t: u32, p: u32, out: &mut [u8]) -> i32 {
    let mut builder = ParamsBuilder::new();
    builder.m_cost(m_kib).t_cost(t).p_cost(p).output_len(out.len());
    if !ad.is_empty() {
        match AssociatedData::new(ad) {
            Ok(data) => { builder.data(data); }
            Err(_) => return -2,
        }
    }
    let params = match builder.build() { Ok(p) => p, Err(_) => return -1 };
    let hasher = if secret.is_empty() {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    } else {
        match Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params) {
            Ok(h) => h,
            Err(_) => return -3,
        }
    };
    match hasher.hash_password_into(password, salt, out) { Ok(()) => 0, Err(_) => -4 }
}

/// ML-KEM-1024 sizes in bytes: key-generation seed (d || z), encapsulation key, decapsulation key,
/// ciphertext, encapsulation randomness (m) and shared secret.
pub const MLKEM_SEED: usize = 64;
pub const MLKEM_PUBLIC: usize = 1568;
pub const MLKEM_PRIVATE: usize = 3168;
pub const MLKEM_CIPHERTEXT: usize = 1568;
pub const MLKEM_RANDOM: usize = 32;
pub const MLKEM_SHARED: usize = 32;

/// ML-KEM.KeyGen_internal(d, z) with `seed` = d || z. Returns 0, or -1 for a wrong buffer length.
pub fn mlkem_keypair(seed: &[u8], public: &mut [u8], private: &mut [u8]) -> i32 {
    let Ok(seed) = <[u8; MLKEM_SEED]>::try_from(seed) else { return -1 };
    if public.len() != MLKEM_PUBLIC || private.len() != MLKEM_PRIVATE { return -1; }
    let pair = mlkem1024::generate_key_pair(seed);
    public.copy_from_slice(pair.pk());
    private.copy_from_slice(pair.sk());
    0
}

/// ML-KEM.Encaps_internal(ek, m), after the FIPS 203 encapsulation key check. Returns 0, -1 for a
/// wrong buffer length, or -2 when `public` is not a valid encapsulation key.
pub fn mlkem_encapsulate(public: &[u8], m: &[u8], ciphertext: &mut [u8], shared: &mut [u8]) -> i32 {
    let (Ok(public), Ok(m)) = (<&[u8; MLKEM_PUBLIC]>::try_from(public), <[u8; MLKEM_RANDOM]>::try_from(m)) else { return -1 };
    if ciphertext.len() != MLKEM_CIPHERTEXT || shared.len() != MLKEM_SHARED { return -1; }
    let public = mlkem1024::MlKem1024PublicKey::from(public);
    if !mlkem1024::validate_public_key(&public) { return -2; }
    let (ct, ss) = mlkem1024::encapsulate(&public, m);
    ciphertext.copy_from_slice(ct.as_slice());
    shared.copy_from_slice(&ss);
    0
}

/// ML-KEM.Decaps_internal(dk, c), after the FIPS 203 decapsulation key check (the stored H(ek)).
/// Returns 0, -1 for a wrong buffer length, or -2 when `private` fails the check. A changed ciphertext
/// is not an error: it gives an unrelated shared secret (implicit rejection).
pub fn mlkem_decapsulate(private: &[u8], ciphertext: &[u8], shared: &mut [u8]) -> i32 {
    let (Ok(private), Ok(ciphertext)) = (<&[u8; MLKEM_PRIVATE]>::try_from(private), <&[u8; MLKEM_CIPHERTEXT]>::try_from(ciphertext)) else { return -1 };
    if shared.len() != MLKEM_SHARED { return -1; }
    let private = mlkem1024::MlKem1024PrivateKey::from(private);
    let ciphertext = mlkem1024::MlKem1024Ciphertext::from(ciphertext);
    if !mlkem1024::validate_private_key(&private, &ciphertext) { return -2; }
    shared.copy_from_slice(&mlkem1024::decapsulate(&private, &ciphertext));
    0
}

#[no_mangle]
pub extern "C" fn eh_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buf.as_mut_ptr();
    core::mem::forget(buf);
    ptr
}

/// # Safety
/// `ptr` must come from `eh_alloc` with the same `len`. The buffer is zeroed before release.
#[no_mangle]
pub unsafe extern "C" fn eh_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() { return; }
    let mut buf = Vec::from_raw_parts(ptr, len.max(1), len.max(1));
    for b in buf.iter_mut() { core::ptr::write_volatile(b, 0); }
    drop(buf);
}

/// # Safety
/// Every pointer/length pair must describe memory obtained from `eh_alloc`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn eh_argon2id(
    pwd: *const u8, pwd_len: usize, salt: *const u8, salt_len: usize,
    secret: *const u8, secret_len: usize, ad: *const u8, ad_len: usize,
    m_kib: u32, t: u32, p: u32, out: *mut u8, out_len: usize,
) -> i32 {
    let slice = |ptr: *const u8, len: usize| if len == 0 { &[][..] } else { core::slice::from_raw_parts(ptr, len) };
    let out = core::slice::from_raw_parts_mut(out, out_len);
    derive(slice(pwd, pwd_len), slice(salt, salt_len), slice(secret, secret_len), slice(ad, ad_len), m_kib, t, p, out)
}

/// # Safety
/// The pointers must come from `eh_alloc` with the sizes `MLKEM_SEED`, `MLKEM_PUBLIC` and `MLKEM_PRIVATE`.
#[no_mangle]
pub unsafe extern "C" fn eh_mlkem1024_keypair(seed: *const u8, public: *mut u8, private: *mut u8) -> i32 {
    mlkem_keypair(core::slice::from_raw_parts(seed, MLKEM_SEED), core::slice::from_raw_parts_mut(public, MLKEM_PUBLIC),
        core::slice::from_raw_parts_mut(private, MLKEM_PRIVATE))
}

/// # Safety
/// The pointers must come from `eh_alloc` with the sizes `MLKEM_PUBLIC`, `MLKEM_RANDOM`, `MLKEM_CIPHERTEXT`
/// and `MLKEM_SHARED`.
#[no_mangle]
pub unsafe extern "C" fn eh_mlkem1024_encapsulate(public: *const u8, m: *const u8, ciphertext: *mut u8, shared: *mut u8) -> i32 {
    mlkem_encapsulate(core::slice::from_raw_parts(public, MLKEM_PUBLIC), core::slice::from_raw_parts(m, MLKEM_RANDOM),
        core::slice::from_raw_parts_mut(ciphertext, MLKEM_CIPHERTEXT), core::slice::from_raw_parts_mut(shared, MLKEM_SHARED))
}

/// # Safety
/// The pointers must come from `eh_alloc` with the sizes `MLKEM_PRIVATE`, `MLKEM_CIPHERTEXT` and `MLKEM_SHARED`.
#[no_mangle]
pub unsafe extern "C" fn eh_mlkem1024_decapsulate(private: *const u8, ciphertext: *const u8, shared: *mut u8) -> i32 {
    mlkem_decapsulate(core::slice::from_raw_parts(private, MLKEM_PRIVATE), core::slice::from_raw_parts(ciphertext, MLKEM_CIPHERTEXT),
        core::slice::from_raw_parts_mut(shared, MLKEM_SHARED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9106_argon2id_vector() {
        let mut out = [0u8; 32];
        assert_eq!(derive(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, &mut out), 0);
        let expected = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
    }

    /// The known-answer tests (ACVP vectors) run in tests/crypto.test.mjs against the built module.
    #[test]
    fn mlkem1024_round_trip_checks_and_implicit_rejection() {
        let (mut public, mut private) = ([0u8; MLKEM_PUBLIC], [0u8; MLKEM_PRIVATE]);
        assert_eq!(mlkem_keypair(&[7; MLKEM_SEED], &mut public, &mut private), 0);
        let (mut ct, mut ss, mut opened) = ([0u8; MLKEM_CIPHERTEXT], [0u8; MLKEM_SHARED], [0u8; MLKEM_SHARED]);
        assert_eq!(mlkem_encapsulate(&public, &[9; MLKEM_RANDOM], &mut ct, &mut ss), 0);
        assert_eq!(mlkem_decapsulate(&private, &ct, &mut opened), 0);
        assert_eq!(ss, opened);
        ct[0] ^= 1;
        assert_eq!(mlkem_decapsulate(&private, &ct, &mut opened), 0);
        assert_ne!(ss, opened, "a changed ciphertext gives another secret");
        let mut bad = public;
        bad[0] = 0xff; bad[1] = 0xff; // first coefficient 4095, not below q = 3329
        assert_eq!(mlkem_encapsulate(&bad, &[9; MLKEM_RANDOM], &mut ct, &mut ss), -2);
        let mut bad = private;
        bad[MLKEM_PRIVATE - 64] ^= 1; // the stored H(ek)
        assert_eq!(mlkem_decapsulate(&bad, &ct, &mut opened), -2);
        assert_eq!(mlkem_keypair(&[7; 63], &mut public, &mut private), -1);
    }
}
