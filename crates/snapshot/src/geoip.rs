//! nginx geoip variables over MaxMind DB files.
//!
//! nginx 1.31 reads MaxMind DB through libmaxminddb as well as the legacy
//! GeoIP format; only MaxMind DB is read here, the format MaxMind still
//! publishes. Each variable is one field of the record for an address.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use maxminddb::{PathElement, Reader};
use proxelo_api::snapshot::v1::lookup_geoip::Field;
use serde::de::{Deserializer, Visitor};

use crate::access::RealIp;

/// An opened database, shared by the lookups naming its file.
pub type Db = Arc<Reader<Vec<u8>>>;

/// One geoip variable.
#[derive(Debug)]
pub struct GeoipTable {
    pub db: Db,
    pub field: Field,
    /// geoip_proxy and geoip_proxy_recursive.
    pub proxy: Option<RealIp>,
}

/// The value a record field held, with the types nginx accepts.
enum Value {
    Str(String),
    Float(f64),
    Int(i64),
    Other,
}

struct ValueVisitor;

impl<'de> Visitor<'de> for ValueVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a MaxMind DB value")
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::Str(v.to_owned()))
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Value, E> {
        Ok(Value::Str(v.to_owned()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Value::Float(v))
    }
    fn visit_f32<E>(self, v: f32) -> Result<Value, E> {
        Ok(Value::Float(v.into()))
    }
    // nginx takes uint16, uint32 and int32 as integers.
    fn visit_u16<E>(self, v: u16) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }
    fn visit_u32<E>(self, v: u32) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }
    fn visit_i32<E>(self, v: i32) -> Result<Value, E> {
        Ok(Value::Int(v.into()))
    }
    fn visit_u64<E>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_u128<E>(self, _: u128) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_borrowed_bytes<E>(self, _: &'de [u8]) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_bytes<E>(self, _: &[u8]) -> Result<Value, E> {
        Ok(Value::Other)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, _: A) -> Result<Value, A::Error> {
        Ok(Value::Other)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Value, A::Error> {
        Ok(Value::Other)
    }
}

impl<'de> serde::Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ValueVisitor)
    }
}

/// ISO 3166 alpha-2 to alpha-3, as nginx's table: MaxMind DB holds alpha-2
/// codes only.
const ALPHA3: &str = "\
ADANDAEAREAFAFGAGATGAIAIAALALBAMARMAOAGOAQATAARARGASASMATAUTAUAUSAWABWAXALAAZAZE\
BABIHBBBRBBDBGDBEBELBFBFABGBGRBHBHRBIBDIBJBENBLBLMBMBMUBNBRNBOBOLBQBESBRBRABSBHS\
BTBTNBVBVTBWBWABYBLRBZBLZCACANCCCCKCDCODCFCAFCGCOGCHCHECICIVCKCOKCLCHLCMCMRCNCHN\
COCOLCRCRICUCUBCVCPVCWCUWCXCXRCYCYPCZCZEDEDEUDJDJIDKDNKDMDMADODOMDZDZAECECUEEEST\
EGEGYEHESHERERIESESPETETHFIFINFJFJIFKFLKFMFSMFOFROFRFRAGAGABGBGBRGDGRDGEGEOGFGUF\
GGGGYGHGHAGIGIBGLGRLGMGMBGNGINGPGLPGQGNQGRGRCGSSGSGTGTMGUGUMGWGNBGYGUYHKHKGHMHMD\
HNHNDHRHRVHTHTIHUHUNIDIDNIEIRLILISRIMIMNININDIOIOTIQIRQIRIRNISISLITITAJEJEYJMJAM\
JOJORJPJPNKEKENKGKGZKHKHMKIKIRKMCOMKNKNAKPPRKKRKORKWKWTKYCYMKZKAZLALAOLBLBNLCLCA\
LILIELKLKALRLBRLSLSOLTLTULULUXLVLVALYLBYMAMARMCMCOMDMDAMEMNEMFMAFMGMDGMHMHLMKMKD\
MLMLIMMMMRMNMNGMOMACMPMNPMQMTQMRMRTMSMSRMTMLTMUMUSMVMDVMWMWIMXMEXMYMYSMZMOZNANAM\
NCNCLNENERNFNFKNGNGANINICNLNLDNONORNPNPLNRNRUNUNIUNZNZLOMOMNPAPANPEPERPFPYFPGPNG\
PHPHLPKPAKPLPOLPMSPMPNPCNPRPRIPSPSEPTPRTPWPLWPYPRYQAQATREREUROROURSSRBRURUSRWRWA\
SASAUSBSLBSCSYCSDSDNSESWESGSGPSHSHNSISVNSJSJMSKSVKSLSLESMSMRSNSENSOSOMSRSURSSSSD\
STSTPSVSLVSXSXMSYSYRSZSWZTCTCATDTCDTFATFTGTGOTHTHATJTJKTKTKLTLTLSTMTKMTNTUNTOTON\
TRTURTTTTOTVTUVTWTWNTZTZAUAUKRUGUGAUMUMIUSUSAUYURYUZUZBVAVATVCVCTVEVENVGVGBVIVIR\
VNVNMVUVUTWFWLFWSWSMYEYEMYTMYTZAZAFZMZMBZWZWE";

fn alpha3(code: &str) -> Option<&'static str> {
    let code = code.as_bytes();
    if code.len() != 2 {
        return None;
    }
    ALPHA3
        .as_bytes()
        .chunks(5)
        .position(|e| e[..2] == *code)
        .map(|i| &ALPHA3[i * 5 + 2..i * 5 + 5])
}

/// The paths each field reads, tried in turn.
fn paths(field: Field) -> &'static [&'static [PathElement<'static>]] {
    use PathElement::{Index, Key};
    match field {
        Field::CountryCode | Field::CountryCode3 => &[&[Key("country"), Key("iso_code")]],
        Field::CountryName => &[&[Key("country"), Key("names"), Key("en")]],
        Field::ContinentCode => &[&[Key("continent"), Key("code")]],
        Field::Region => &[&[Key("subdivisions"), Index(0), Key("iso_code")]],
        Field::RegionName => &[&[Key("subdivisions"), Index(0), Key("names"), Key("en")]],
        Field::City => &[&[Key("city"), Key("names"), Key("en")]],
        Field::PostalCode => &[&[Key("postal"), Key("code")]],
        Field::Latitude => &[&[Key("location"), Key("latitude")]],
        Field::Longitude => &[&[Key("location"), Key("longitude")]],
        Field::DmaCode => &[&[Key("location"), Key("metro_code")]],
        Field::Org => &[
            &[Key("autonomous_system_organization")],
            &[Key("isp")],
            &[Key("organization")],
            &[Key("domain")],
        ],
        Field::Unspecified => &[],
    }
}

impl GeoipTable {
    /// The field for `ip` written to `out`, nothing when not found.
    pub fn find_into(&self, ip: IpAddr, out: &mut Vec<u8>) {
        // A v4-mapped address is looked up as IPv4; an IPv6 one fails in an
        // IPv4 database.
        let ip = ip.to_canonical();
        let Ok(found) = self.db.lookup(ip) else {
            return;
        };
        for path in paths(self.field) {
            let Ok(Some(v)) = found.decode_path::<Value>(path) else {
                continue;
            };
            match (self.field, v) {
                (Field::CountryCode3, Value::Str(s)) => {
                    out.extend_from_slice(alpha3(&s).unwrap_or_default().as_bytes());
                }
                (Field::Latitude | Field::Longitude, Value::Float(f)) => {
                    // nginx: a coordinate outside -180..180, or NaN, is not
                    // found.
                    if (-180.0..=180.0).contains(&f) {
                        coordinate(out, f);
                    }
                }
                (Field::DmaCode, Value::Int(n)) => out.extend_from_slice(n.to_string().as_bytes()),
                (Field::Latitude | Field::Longitude | Field::DmaCode, _) => {}
                (_, Value::Str(s)) => out.extend_from_slice(s.as_bytes()),
                _ => continue,
            }
            return;
        }
    }
}

/// `%.4f` as nginx's ngx_sprintf writes it: the fraction rounded half up
/// from the truncated integer part.
fn coordinate(out: &mut Vec<u8>, f: f64) {
    let neg = f < 0.0;
    let f = f.abs();
    let mut whole = f as u64;
    let mut frac = ((f - whole as f64) * 10_000.0 + 0.5) as u64;
    if frac == 10_000 {
        whole += 1;
        frac = 0;
    }
    if neg {
        out.push(b'-');
    }
    out.extend_from_slice(format!("{whole}.{frac:04}").as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(file: &str, field: Field) -> GeoipTable {
        let path = format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"));
        GeoipTable {
            db: Arc::new(Reader::open_readfile(path).unwrap()),
            field,
            proxy: None,
        }
    }

    fn get(t: &GeoipTable, ip: &str) -> String {
        let mut out = Vec::new();
        t.find_into(ip.parse().unwrap(), &mut out);
        String::from_utf8(out).unwrap()
    }

    // The values nginx 1.31.10 gave for the same files and addresses.
    #[test]
    fn fields_as_nginx() {
        let cases: &[(&str, Field, [&str; 5])] = &[
            // 127.0.0.1, 10.1.2.3, 10.2.0.1, 2001:db8::5, 8.8.8.8
            (
                "country.mmdb",
                Field::CountryCode,
                ["KR", "DE", "XK", "US", ""],
            ),
            (
                "country.mmdb",
                Field::CountryCode3,
                ["KOR", "DEU", "", "USA", ""],
            ),
            (
                "country.mmdb",
                Field::CountryName,
                ["South Korea", "Germany", "Kosovo", "United States", ""],
            ),
            (
                "asn.mmdb",
                Field::Org,
                ["Example Net", "Example ISP", "example.org", "Doc Org", ""],
            ),
            (
                "city.mmdb",
                Field::ContinentCode,
                ["AS", "NA", "", "AS", ""],
            ),
            (
                "city.mmdb",
                Field::CountryCode3,
                ["KOR", "USA", "FRA", "JPN", ""],
            ),
            (
                "city.mmdb",
                Field::CountryName,
                ["South Korea", "United States", "", "Japan", ""],
            ),
            ("city.mmdb", Field::Region, ["11", "CA", "", "13", ""]),
            (
                "city.mmdb",
                Field::RegionName,
                ["Seoul", "California", "", "Tokyo", ""],
            ),
            (
                "city.mmdb",
                Field::City,
                ["Seoul", "Mountain View", "", "Tokyo", ""],
            ),
            (
                "city.mmdb",
                Field::PostalCode,
                ["04524", "94043", "", "100-0001", ""],
            ),
            (
                "city.mmdb",
                Field::Latitude,
                ["37.5665", "37.3860", "", "35.6895", ""],
            ),
            (
                "city.mmdb",
                Field::Longitude,
                ["126.9780", "-122.0838", "", "139.6917", ""],
            ),
            ("city.mmdb", Field::DmaCode, ["", "807", "", "", ""]),
        ];
        let ips = [
            "127.0.0.1",
            "10.1.2.3",
            "10.2.0.1",
            "2001:db8::5",
            "8.8.8.8",
        ];
        for (file, field, want) in cases {
            let t = table(file, *field);
            for (ip, w) in ips.iter().zip(want) {
                assert_eq!(get(&t, ip), *w, "{file} {field:?} {ip}");
            }
        }
    }

    #[test]
    fn ipv4_database() {
        let t = table("country4.mmdb", Field::CountryCode);
        assert_eq!(get(&t, "127.0.0.1"), "CA");
        assert_eq!(get(&t, "::ffff:127.0.0.1"), "CA");
        assert_eq!(get(&t, "2001:db8::5"), "");
    }

    #[test]
    fn alpha3_and_coordinates() {
        assert_eq!(alpha3("KR"), Some("KOR"));
        assert_eq!(alpha3("AD"), Some("AND"));
        assert_eq!(alpha3("ZW"), Some("ZWE"));
        assert_eq!(alpha3("XK"), None);
        assert_eq!(alpha3("K"), None);
        let f = |v: f64| {
            let mut out = Vec::new();
            coordinate(&mut out, v);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(f(-122.08385), "-122.0838");
        assert_eq!(f(0.99996), "1.0000");
        assert_eq!(f(-0.00004), "-0.0000");
        assert_eq!(f(180.0), "180.0000");
    }
}
