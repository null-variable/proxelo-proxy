//! The outputs nginx 1.31.10's xslt filter gave for the same files.

use proxelo_xslt::{Dtd, Output, Params, Sheet, transform};

fn data(name: &str) -> String {
    format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(data(name)).unwrap()
}

fn pairs(p: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    p.iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

#[test]
fn page_with_params() {
    let dtd = Dtd::load(&data("ents.dtd")).unwrap();
    let page = Sheet::load(&data("page.xsl")).unwrap();
    // The location's xslt_string_param replaces the inherited xslt_param
    // list; then come the stylesheet's own parameters.
    let params = Params {
        xpath: pairs(&[("s", "'a b'"), ("who", "'param'")]),
        strings: pairs(&[("q", "it's \"x\"")]),
    };
    let out = transform(&read("doc.xml"), Some(&dtd), false, &[(&page, params)]).unwrap();
    assert_eq!(
        out,
        Output {
            body: "<html><body>\n<h1>Hello &amp; 안녕</h1>\n<p>who=param q=it's \"x\" s=a b lang=ko</p>\n<ul>\n<li>1:one</li>\n<li>2:two</li>\n</ul>\n</body></html>\n".into(),
            media_type: None,
            encoding: Some("utf-8".into()),
            html: true,
        }
    );
}

#[test]
fn chain() {
    let dtd = Dtd::load(&data("ents.dtd")).unwrap();
    let page = Sheet::load(&data("page.xsl")).unwrap();
    let wrap = Sheet::load(&data("wrap.xsl")).unwrap();
    let out = transform(
        &read("doc.xml"),
        Some(&dtd),
        false,
        &[
            (
                &page,
                Params {
                    xpath: pairs(&[("who", "'world'")]),
                    ..Params::default()
                },
            ),
            // tag=$arg_t without quotes is an XPath path: nothing.
            (
                &wrap,
                Params {
                    xpath: pairs(&[("who", "'world'"), ("tag", "T1")]),
                    ..Params::default()
                },
            ),
        ],
    )
    .unwrap();
    assert_eq!(out.media_type.as_deref(), Some("application/x-wrapped"));
    assert_eq!(out.encoding.as_deref(), Some("ISO-8859-1"));
    assert!(!out.html);
    assert_eq!(
        String::from_utf8(out.body).unwrap(),
        "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<wrapped tag=\"\">\n  <html>\n    <body>\n      <h1>Hello &amp; &#50504;&#45397;</h1>\n      <p>who=world q= s= lang=ko</p>\n      <ul>\n        <li>1:one</li>\n        <li>2:two</li>\n      </ul>\n    </body>\n  </html>\n</wrapped>\n"
    );
}

#[test]
fn entities_and_failures() {
    let dtd = Dtd::load(&data("ents.dtd")).unwrap();
    let text = Sheet::load(&data("text.xsl")).unwrap();
    let run = |doc: &[u8], dtd: Option<&Dtd>, ext: bool| {
        transform(doc, dtd, ext, &[(&text, Params::default())])
            .map(|o| String::from_utf8(o.body).unwrap())
    };
    assert_eq!(
        run(&read("doc.xml"), Some(&dtd), false).as_deref(),
        Some("T:Hello & 안녕")
    );
    // Without xml_external_entities the SYSTEM entities read nothing.
    assert_eq!(run(&read("ext.xml"), None, false).as_deref(), Some("T:xy"));
    let host = std::fs::read_to_string("/etc/hostname").ok();
    if let Some(h) = host {
        assert_eq!(run(&read("ext.xml"), None, true), Some(format!("T:x{h}y")));
    }
    assert_eq!(run(&read("bad.xml"), None, false), None);
    assert_eq!(run(b"not xml\n", None, false), None);
    assert_eq!(run(b"", None, false), None);
    // An undefined entity without the DTD is no error.
    assert_eq!(
        run(&read("doc.xml"), None, false).as_deref(),
        Some("T:Hello & ")
    );
    assert!(Sheet::load(&data("none.xsl")).is_err());
    assert!(Dtd::load(&data("none.dtd")).is_err());
}
