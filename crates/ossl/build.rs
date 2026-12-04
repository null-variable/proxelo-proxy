//! Enables `ech` when the linked OpenSSL is 4.0 or newer and built with ECH,
//! from what openssl-sys reports about it.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(ech)");
    let version = std::env::var("DEP_OPENSSL_VERSION_NUMBER")
        .ok()
        .and_then(|v| u64::from_str_radix(&v, 16).ok())
        .unwrap_or(0);
    let conf = std::env::var("DEP_OPENSSL_CONF").unwrap_or_default();
    if version >= 0x4000_0000 && !conf.split(',').any(|c| c == "OPENSSL_NO_ECH") {
        println!("cargo::rustc-cfg=ech");
    }
}
