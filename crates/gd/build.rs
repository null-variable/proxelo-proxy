//! Links libgd as found by pkg-config (gdlib.pc), as nginx's configure
//! looks for it.

fn main() {
    if let Err(e) = pkg_config::Config::new()
        .atleast_version("2.1")
        .probe("gdlib")
    {
        panic!("libgd 2.1 or newer is needed (gdlib.pc): {e}");
    }
}
