//! OpenSSL's allocations through jemalloc. A handshake makes thousands of
//! them, and musl's malloc takes one lock for all threads.

use std::ffi::{c_char, c_int, c_void};

unsafe extern "C" {
    fn CRYPTO_set_mem_functions(
        malloc: unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void,
        realloc: unsafe extern "C" fn(*mut c_void, usize, *const c_char, c_int) -> *mut c_void,
        free: unsafe extern "C" fn(*mut c_void, *const c_char, c_int),
    ) -> c_int;
}

unsafe extern "C" fn malloc(n: usize, _: *const c_char, _: c_int) -> *mut c_void {
    // SAFETY: jemalloc's malloc takes any size.
    unsafe { tikv_jemalloc_sys::malloc(n) }
}

unsafe extern "C" fn realloc(p: *mut c_void, n: usize, _: *const c_char, _: c_int) -> *mut c_void {
    // SAFETY: OpenSSL passes null or a pointer from `malloc` or `realloc`.
    unsafe { tikv_jemalloc_sys::realloc(p, n) }
}

unsafe extern "C" fn free(p: *mut c_void, _: *const c_char, _: c_int) {
    // SAFETY: as for `realloc`.
    unsafe { tikv_jemalloc_sys::free(p) }
}

/// Makes OpenSSL allocate with jemalloc. False when it has allocated before,
/// and then nothing changes.
pub fn use_jemalloc() -> bool {
    // SAFETY: the three functions belong together, and OpenSSL refuses them
    // once a pointer of its default allocator exists.
    unsafe { CRYPTO_set_mem_functions(malloc, realloc, free) == 1 }
}

#[cfg(test)]
mod tests {
    #[test]
    fn openssl_works_on_jemalloc() {
        assert!(super::use_jemalloc());
        openssl::sha::sha256(b"x");
        openssl::rsa::Rsa::generate(2048).unwrap();
    }
}
