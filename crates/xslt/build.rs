//! Builds the C side, which includes libxml2's and libxslt's headers, and
//! links both libraries as found by pkg-config, as nginx's configure looks
//! for them.

fn main() {
    let mut build = cc::Build::new();
    for (name, version) in [
        ("libxml-2.0", "2.9"),
        ("libxslt", "1.1"),
        ("libexslt", "0.8"),
    ] {
        let lib = pkg_config::Config::new()
            .atleast_version(version)
            .probe(name)
            .unwrap_or_else(|e| panic!("{name} {version} or newer is needed: {e}"));
        build.includes(&lib.include_paths);
    }
    build
        .file("csrc/xslt.c")
        .warnings(true)
        .compile("proxelo_xslt");
    println!("cargo:rerun-if-changed=csrc/xslt.c");
}
