//! Lookup variables: nginx map, geo, split_clients and json_set.
//!
//! A lookup expands its source template and finds the value in a table built
//! once per snapshot. Serving evaluates them through the request's variable
//! cache; this module only holds the tables and answers lookups.

use std::collections::HashMap;
use std::net::IpAddr;

use foldhash::fast::FixedState;
use proxelo_api::snapshot::v1::{self as ir, lookup, lookup_json_step, lookup_map_entry};

use crate::access::{Cidr, RealIp};
pub use crate::geoip::GeoipTable;
use crate::runtime::{Captures, MatchError, Pattern};
use crate::template::{self, Template};

type Map<V> = HashMap<Box<[u8]>, V, FixedState>;
/// Networks of one prefix length: masked address to value index.
type Prefixes<A> = (u8, HashMap<A, u32, FixedState>);

/// One lookup variable.
#[derive(Debug)]
pub struct Lookup {
    pub name: Box<str>,
    /// Empty for geo means the client address.
    pub source: Template,
    pub table: Table,
}

#[derive(Debug)]
pub enum Table {
    /// nginx set: no value until a rewrite step sets it.
    Set,
    Map(MapTable),
    Geo(GeoTable),
    Split(SplitTable),
    Json(JsonTable),
    Geoip(GeoipTable),
}

/// nginx json_set: the value at `path` in the source JSON.
#[derive(Debug)]
pub struct JsonTable {
    pub path: Box<[JsonStep]>,
    /// Containers nested deeper make the source invalid (json_max_depth).
    pub max_depth: u32,
}

/// One step of a json_set path: an object member or an array element.
#[derive(Debug, PartialEq, Eq)]
pub enum JsonStep {
    Key(Box<[u8]>),
    Index(u32),
}

/// nginx map.
#[derive(Debug)]
pub struct MapTable {
    /// Lowercase keys.
    exact: Map<Template>,
    /// hostnames: `*.name` and `.name`, keyed by `name`.
    head: Map<Template>,
    /// hostnames: `.name`, which also matches `name`.
    head_self: Map<Template>,
    /// hostnames: `name.*`, keyed by `name`.
    tail: Map<Template>,
    regex: Box<[(Pattern, Template)]>,
    pub default: Template,
    pub hostnames: bool,
}

impl MapTable {
    /// The value for `key`, which must be lowercase when `lower` is the
    /// lowercased form. A regex match leaves its groups in `caps`, as nginx
    /// does, so the value can use them.
    pub fn find(
        &self,
        key: &[u8],
        lower: &[u8],
        caps: &mut Captures,
    ) -> Result<&Template, MatchError> {
        let lower = if self.hostnames {
            lower.strip_suffix(b".").unwrap_or(lower)
        } else {
            lower
        };
        if let Some(v) = self.exact.get(lower) {
            return Ok(v);
        }
        if self.hostnames && !lower.is_empty() {
            if let Some(v) = self.head_self.get(lower) {
                return Ok(v);
            }
            for (i, _) in lower.iter().enumerate().filter(|&(_, &b)| b == b'.') {
                if let Some(v) = self.head.get(&lower[i + 1..]) {
                    return Ok(v);
                }
            }
            for (i, _) in lower.iter().enumerate().rev().filter(|&(_, &b)| b == b'.') {
                if let Some(v) = self.tail.get(&lower[..i]) {
                    return Ok(v);
                }
            }
        }
        // nginx tries regexes only for a non-empty value.
        if !key.is_empty() {
            for (re, v) in &self.regex {
                if re.captures(key, caps)? {
                    return Ok(v);
                }
            }
        }
        Ok(&self.default)
    }
}

/// nginx geo: with CIDRs the longest prefix that contains the address,
/// with ranges the IPv4 range that does.
#[derive(Debug)]
pub struct GeoTable {
    /// Per prefix length, longest first: masked address to value index.
    v4: Box<[Prefixes<u32>]>,
    v6: Box<[Prefixes<u128>]>,
    /// nginx geo ranges: per upper 16 bits of the address, the disjoint
    /// ranges of the lower 16 in order, with their value index.
    ranges: Option<HashMap<u16, Box<[Chunk]>, FixedState>>,
    values: Box<[Box<[u8]>]>,
    pub default: Box<[u8]>,
    /// nginx geo proxy and proxy_recursive: the address X-Forwarded-For
    /// reports when it comes from one of these.
    pub proxy: Option<RealIp>,
}

/// A range of the lower 16 bits of addresses and its value index.
type Chunk = (u16, u16, u32);

/// Adds `start..=end` as nginx ngx_http_geo_add_range does, one 64k block
/// at a time: a range equal to one there replaces its value, one inside it
/// splits it, and any other overlap is an error naming the block's range.
fn add_range(
    blocks: &mut HashMap<u16, Vec<Chunk>, FixedState>,
    start: u32,
    end: u32,
    value: u32,
) -> Result<(), String> {
    let mut n = start;
    loop {
        let h = (n >> 16) as u16;
        let s = if n == start { n as u16 } else { 0 };
        let e = if n | 0xffff > end { end as u16 } else { 0xffff };
        let list = blocks.entry(h).or_default();
        if let Err((rs, re)) = add_chunk(list, s, e, value) {
            let [a, b] = h.to_be_bytes();
            let ([c, d], [f, g]) = (rs.to_be_bytes(), re.to_be_bytes());
            return Err(format!("overlaps {a}.{b}.{c}.{d}-{a}.{b}.{f}.{g}"));
        }
        if h == 0xffff {
            return Ok(());
        }
        n = (n + 0x10000) & 0xffff_0000;
        if n > end {
            return Ok(());
        }
    }
}

fn add_chunk(list: &mut Vec<Chunk>, s: u16, e: u16, v: u32) -> Result<(), (u16, u16)> {
    for i in (0..list.len()).rev() {
        let (rs, re, rv) = list[i];
        if e < rs {
            continue;
        }
        if s > re {
            list.insert(i + 1, (s, e, v));
        } else if s == rs && e == re {
            list[i].2 = v;
        } else if s > rs && e < re {
            list[i].1 = s - 1;
            list.insert(i + 1, (s, e, v));
            list.insert(i + 2, (e + 1, re, rv));
        } else if s == rs && e < re {
            list[i] = (s, e, v);
            list.insert(i + 1, (e + 1, re, rv));
        } else if s > rs && e == re {
            list[i].1 = s - 1;
            list.insert(i + 1, (s, e, v));
        } else {
            return Err((rs, re));
        }
        return Ok(());
    }
    list.insert(0, (s, e, v));
    Ok(())
}

/// nginx ngx_http_geo_delete_range: removes, block by block, the ranges
/// equal to the parts of `start..=end`; nginx only warns about the rest.
fn delete_range(blocks: &mut HashMap<u16, Vec<Chunk>, FixedState>, start: u32, end: u32) {
    let mut n = start;
    loop {
        let h = (n >> 16) as u16;
        let s = if n == start { n as u16 } else { 0 };
        let e = if n | 0xffff > end { end as u16 } else { 0xffff };
        if let Some(list) = blocks.get_mut(&h)
            && let Some(i) = list.iter().position(|&(rs, re, _)| rs == s && re == e)
        {
            list.remove(i);
        }
        if h == 0xffff {
            return;
        }
        n = (n + 0x10000) & 0xffff_0000;
        if n > end {
            return;
        }
    }
}

/// An nginx geo range, "start-end" in dotted IPv4.
fn parse_range(s: &str) -> Result<(u32, u32), String> {
    let bad = || format!("{s:?} is not a range of IPv4 addresses");
    let (a, b) = s.split_once('-').ok_or_else(bad)?;
    let a: std::net::Ipv4Addr = a.parse().map_err(|_| bad())?;
    let b: std::net::Ipv4Addr = b.parse().map_err(|_| bad())?;
    let (a, b) = (u32::from(a), u32::from(b));
    if a > b {
        return Err(bad());
    }
    Ok((a, b))
}

fn mask4(a: u32, bits: u8) -> u32 {
    a & u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0)
}

fn mask6(a: u128, bits: u8) -> u128 {
    a & u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0)
}

impl GeoTable {
    /// The value for `ip`. IPv4-mapped IPv6 addresses look up as IPv4;
    /// with ranges, other IPv6 addresses as 255.255.255.255.
    pub fn find(&self, ip: IpAddr) -> &[u8] {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        if let Some(blocks) = &self.ranges {
            let a = match ip {
                IpAddr::V4(a) => u32::from(a),
                IpAddr::V6(_) => u32::MAX,
            };
            let low = a as u16;
            let found = blocks.get(&((a >> 16) as u16)).and_then(|l| {
                l.iter()
                    .find(|&&(s, e, _)| s <= low && low <= e)
                    .map(|&(_, _, i)| i)
            });
            return found.map_or(&self.default, |i| &self.values[i as usize]);
        }
        let found = match ip {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                self.v4.iter().find_map(|(bits, m)| m.get(&mask4(a, *bits)))
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                self.v6.iter().find_map(|(bits, m)| m.get(&mask6(a, *bits)))
            }
        };
        found.map_or(&self.default, |&i| &self.values[i as usize])
    }

    /// The value for a source that is not an address: nginx looks up
    /// 255.255.255.255 (INADDR_NONE).
    pub fn find_none(&self) -> &[u8] {
        self.find(IpAddr::V4(std::net::Ipv4Addr::BROADCAST))
    }
}

/// nginx split_clients.
#[derive(Debug)]
pub struct SplitTable {
    /// Upper bound of each part's hash range, 0 for the rest.
    parts: Box<[(u32, Box<[u8]>)]>,
}

impl SplitTable {
    /// The part `hash` falls in; empty when the percentages do not cover it.
    pub fn find(&self, hash: u32) -> &[u8] {
        self.parts
            .iter()
            .find(|(bound, _)| hash < *bound || *bound == 0)
            .map_or(&[][..], |(_, v)| v)
    }
}

/// MurmurHash2 as nginx computes it for split_clients.
pub fn murmur2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut h = data.len() as u32;
    let (chunks, rest) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M) ^ k;
    }
    if !rest.is_empty() {
        if rest.len() >= 3 {
            h ^= u32::from(rest[2]) << 16;
        }
        if rest.len() >= 2 {
            h ^= u32::from(rest[1]) << 8;
        }
        h ^= u32::from(rest[0]);
        h = h.wrapping_mul(M);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^ (h >> 15)
}

/// `(field, error)` for the caller to place.
type Invalid = (String, String);

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// nginx geo proxy and geoip_proxy: X-Forwarded-For from these CIDRs.
fn forwarded(
    proxies: &[String],
    recursive: bool,
    field: impl Fn(usize) -> String,
) -> Result<Option<RealIp>, Invalid> {
    if proxies.is_empty() {
        return Ok(None);
    }
    let from = proxies
        .iter()
        .enumerate()
        .map(|(i, p)| Cidr::parse(p).map_err(|err| (field(i), err)))
        .collect::<Result<_, _>>()?;
    Ok(Some(RealIp {
        from,
        header: b"x-forwarded-for".as_slice().into(),
        recursive,
        forwarded_hop: 0,
        forwarded_from: Box::default(),
    }))
}

/// The lookups and their names, which templates resolve against.
pub(crate) type Built = (Box<[Lookup]>, Box<[Box<str>]>);

/// Builds the set variables `vars`, then the lookups in order. Each lookup
/// may use the set variables and the lookups before it.
pub(crate) fn build(vars: &[String], list: &[ir::Lookup]) -> Result<Built, Invalid> {
    let mut names: Vec<Box<str>> = Vec::with_capacity(vars.len() + list.len());
    let mut out = Vec::with_capacity(vars.len() + list.len());
    for (i, v) in vars.iter().enumerate() {
        let at = format!("variables[{i}]");
        if !valid_name(v) {
            return Err((at, "must be lowercase letters, digits and '_'".into()));
        }
        if template::is_builtin(v) {
            return Err((at, format!("${v} is a built-in variable")));
        }
        if names.iter().any(|n| **n == **v) {
            return Err((at, format!("${v} is defined twice")));
        }
        names.push(v.as_str().into());
        out.push(Lookup {
            name: v.as_str().into(),
            source: Template::default(),
            table: Table::Set,
        });
    }
    // Lookups naming one database file share it.
    let mut dbs: Vec<(&str, crate::geoip::Db)> = Vec::new();
    for (i, l) in list.iter().enumerate() {
        let at = |f: &str| format!("lookups[{i}].{f}");
        if !valid_name(&l.name) {
            return Err((
                at("name"),
                "must be lowercase letters, digits and '_'".into(),
            ));
        }
        if template::is_builtin(&l.name) {
            return Err((at("name"), format!("${} is a built-in variable", l.name)));
        }
        if names.iter().any(|n| **n == *l.name) {
            return Err((at("name"), format!("${} is defined twice", l.name)));
        }
        let tmpl = |s: &str, f: &str| Template::parse_in(s, &names).map_err(|e| (at(f), e));
        let source = tmpl(&l.source, "source")?;
        let table = match &l.kind {
            Some(lookup::Kind::Map(m)) => {
                if l.source.is_empty() {
                    return Err((at("source"), "must not be empty".into()));
                }
                let mut t = MapTable {
                    exact: Map::default(),
                    head: Map::default(),
                    head_self: Map::default(),
                    tail: Map::default(),
                    regex: Box::default(),
                    default: tmpl(&m.default, "map.default")?,
                    hostnames: m.hostnames,
                };
                let mut regex = Vec::new();
                for (e, entry) in m.entries.iter().enumerate() {
                    let f = format!("map.entries[{e}]");
                    match entry.kind() {
                        lookup_map_entry::Kind::Exact | lookup_map_entry::Kind::Unspecified => {
                            let value = tmpl(&entry.value, &format!("{f}.value"))?;
                            let key = entry.key.to_ascii_lowercase();
                            let put = |map: &mut Map<Template>, k: &str, v: Template| {
                                // nginx keeps the first of duplicate keys.
                                map.entry(k.as_bytes().into()).or_insert(v);
                            };
                            if !m.hostnames {
                                put(&mut t.exact, &key, value);
                            } else if let Some(name) = key.strip_prefix("*.") {
                                put(&mut t.head, name, value);
                            } else if let Some(name) = key.strip_suffix(".*") {
                                put(&mut t.tail, name, value);
                            } else if let Some(name) = key.strip_prefix('.') {
                                put(&mut t.head, name, value.clone());
                                put(&mut t.head_self, name, value);
                            } else {
                                put(&mut t.exact, &key, value);
                            }
                        }
                        kind => {
                            let caseless = kind == lookup_map_entry::Kind::RegexCi;
                            let re = Pattern::new(&entry.key, caseless)
                                .map_err(|e| (at(&format!("{f}.key")), e))?;
                            // The value may use the entry's named captures.
                            let value = Template::parse_with(&entry.value, &names, re.names())
                                .map_err(|e| (at(&format!("{f}.value")), e))?;
                            regex.push((re, value));
                        }
                    }
                }
                t.regex = regex.into();
                Table::Map(t)
            }
            Some(lookup::Kind::Geo(g)) => {
                let mut v4: Vec<Prefixes<u32>> = Vec::new();
                let mut v6: Vec<Prefixes<u128>> = Vec::new();
                let mut blocks = HashMap::default();
                let mut values = Vec::with_capacity(g.entries.len());
                // Entries apply in order: a later duplicate replaces the
                // value, and delete removes what came before.
                for (e, entry) in g.entries.iter().enumerate() {
                    let field = || at(&format!("geo.entries[{e}].cidr"));
                    let idx = values.len() as u32;
                    if g.ranges {
                        let (start, end) =
                            parse_range(&entry.cidr).map_err(|err| (field(), err))?;
                        if entry.delete {
                            delete_range(&mut blocks, start, end);
                        } else {
                            values.push(entry.value.as_bytes().into());
                            add_range(&mut blocks, start, end, idx)
                                .map_err(|err| (field(), err))?;
                        }
                        continue;
                    }
                    let c = Cidr::parse(&entry.cidr).map_err(|err| (field(), err))?;
                    let bits = c.bits();
                    if !entry.delete {
                        values.push(entry.value.as_bytes().into());
                    }
                    match c.addr() {
                        IpAddr::V4(a) => {
                            let k = mask4(u32::from(a), bits);
                            let level = v4.iter_mut().find(|(b, _)| *b == bits);
                            match (level, entry.delete) {
                                (Some((_, m)), true) => _ = m.remove(&k),
                                (Some((_, m)), false) => _ = m.insert(k, idx),
                                (None, true) => {}
                                (None, false) => v4.push((bits, [(k, idx)].into_iter().collect())),
                            }
                        }
                        IpAddr::V6(a) => {
                            let k = mask6(u128::from(a), bits);
                            let level = v6.iter_mut().find(|(b, _)| *b == bits);
                            match (level, entry.delete) {
                                (Some((_, m)), true) => _ = m.remove(&k),
                                (Some((_, m)), false) => _ = m.insert(k, idx),
                                (None, true) => {}
                                (None, false) => v6.push((bits, [(k, idx)].into_iter().collect())),
                            }
                        }
                    }
                }
                v4.sort_by_key(|p| std::cmp::Reverse(p.0));
                v6.sort_by_key(|p| std::cmp::Reverse(p.0));
                let proxy = forwarded(&g.proxies, g.proxy_recursive, |i| {
                    at(&format!("geo.proxies[{i}]"))
                })?;
                Table::Geo(GeoTable {
                    v4: v4.into(),
                    v6: v6.into(),
                    ranges: g.ranges.then(|| {
                        blocks
                            .into_iter()
                            .map(|(h, l): (u16, Vec<Chunk>)| (h, l.into_boxed_slice()))
                            .collect()
                    }),
                    values: values.into(),
                    default: g.default.as_bytes().into(),
                    proxy,
                })
            }
            Some(lookup::Kind::Split(s)) => {
                if l.source.is_empty() {
                    return Err((at("source"), "must not be empty".into()));
                }
                // As nginx computes the bounds: cumulative shares of the
                // 32-bit hash space; the part reaching 100% takes the rest.
                let mut sum = 0u32;
                let mut last = 0u32;
                let mut parts = Vec::with_capacity(s.parts.len());
                for (p, part) in s.parts.iter().enumerate() {
                    sum = if part.basis_points == 0 {
                        10_000
                    } else {
                        sum.saturating_add(part.basis_points)
                    };
                    if sum > 10_000 {
                        return Err((
                            at(&format!("split.parts[{p}]")),
                            "percentages add up to more than 100%".into(),
                        ));
                    }
                    let bound = if sum == 10_000 {
                        0
                    } else {
                        last = last.wrapping_add(
                            (u64::from(part.basis_points) * 0xffff_ffff / 10_000) as u32,
                        );
                        last
                    };
                    parts.push((bound, part.value.as_bytes().into()));
                }
                Table::Split(SplitTable {
                    parts: parts.into(),
                })
            }
            Some(lookup::Kind::Json(j)) => {
                if l.source.is_empty() {
                    return Err((at("source"), "must not be empty".into()));
                }
                if j.path.is_empty() {
                    return Err((at("json.path"), "must not be empty".into()));
                }
                let mut path = Vec::with_capacity(j.path.len());
                for (s, step) in j.path.iter().enumerate() {
                    path.push(match &step.step {
                        Some(lookup_json_step::Step::Key(k)) => JsonStep::Key(k.as_bytes().into()),
                        Some(lookup_json_step::Step::Index(n)) => JsonStep::Index(*n),
                        None => return Err((at(&format!("json.path[{s}]")), "missing".into())),
                    });
                }
                let max_depth = match j.max_depth {
                    0 => 32,
                    n @ 1..=256 => n,
                    _ => return Err((at("json.max_depth"), "must be at most 256".into())),
                };
                Table::Json(JsonTable {
                    path: path.into(),
                    max_depth,
                })
            }
            Some(lookup::Kind::Geoip(g)) => {
                let field = ir::lookup_geoip::Field::try_from(g.field)
                    .ok()
                    .filter(|f| *f != ir::lookup_geoip::Field::Unspecified)
                    .ok_or_else(|| (at("geoip.field"), "missing".into()))?;
                let db = match dbs.iter().find(|(p, _)| **p == *g.path) {
                    Some((_, db)) => db.clone(),
                    None => {
                        let db = maxminddb::Reader::open_readfile(&g.path)
                            .map_err(|e| (at("geoip.path"), format!("{}: {e}", g.path)))?;
                        let db = std::sync::Arc::new(db);
                        dbs.push((g.path.as_str(), db.clone()));
                        db
                    }
                };
                let proxy = forwarded(&g.proxies, g.proxy_recursive, |i| {
                    at(&format!("geoip.proxies[{i}]"))
                })?;
                Table::Geoip(GeoipTable { db, field, proxy })
            }
            None => return Err((at("kind"), "missing".into())),
        };
        names.push(l.name.as_str().into());
        out.push(Lookup {
            name: l.name.as_str().into(),
            source,
            table,
        });
    }
    Ok((out.into(), names.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::template::Part;
    use std::sync::Arc;

    fn map(entries: Vec<ir::LookupMapEntry>, hostnames: bool) -> ir::Lookup {
        ir::Lookup {
            name: "m".into(),
            source: "$host".into(),
            kind: Some(lookup::Kind::Map(ir::LookupMap {
                entries,
                default: "none".into(),
                hostnames,
            })),
        }
    }

    fn entry(kind: lookup_map_entry::Kind, key: &str, value: &str) -> ir::LookupMapEntry {
        ir::LookupMapEntry {
            kind: kind.into(),
            key: key.into(),
            value: value.into(),
        }
    }

    fn lit(t: &Template) -> String {
        t.parts()
            .iter()
            .map(|p| match p {
                Part::Lit(l) => String::from_utf8_lossy(l).into_owned(),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn map_order() {
        use lookup_map_entry::Kind::*;
        let (ls, _) = build(
            &[],
            &[map(
                vec![
                    entry(Regex, "^/a/(.*)$", "re:$1"),
                    entry(Exact, "/A/x", "exact"),
                    entry(RegexCi, "^/B", "ci"),
                ],
                false,
            )],
        )
        .unwrap();
        let Table::Map(t) = &ls[0].table else {
            panic!()
        };
        let mut caps = Captures::default();
        let mut find = |k: &str| {
            let v = t
                .find(k.as_bytes(), k.to_ascii_lowercase().as_bytes(), &mut caps)
                .unwrap();
            lit(v)
        };
        assert_eq!(find("/a/x"), "exact");
        assert!(find("/a/y").starts_with("re:"));
        assert_eq!(find("/b/1"), "ci");
        assert_eq!(find(""), "none");
        assert_eq!(find("/c"), "none");
    }

    #[test]
    fn map_named_captures() {
        use lookup_map_entry::Kind::*;
        // nginx: a regex entry's value may use the entry's named groups.
        let (ls, _) = build(
            &[],
            &[map(
                vec![entry(Regex, r"^(?<sub>.+)\.pmh\.so$", "$sub.pmh.codes")],
                false,
            )],
        )
        .unwrap();
        let Table::Map(t) = &ls[0].table else {
            panic!()
        };
        let v = t
            .find(b"a.pmh.so", b"a.pmh.so", &mut Captures::default())
            .unwrap();
        assert_eq!(lit(v), "Var(Capture(1)).pmh.codes");
        // Another entry's group name is unknown.
        let err = build(
            &[],
            &[map(
                vec![
                    entry(Regex, "^(?<sub>a)$", "x"),
                    entry(Regex, "^b$", "$sub"),
                ],
                false,
            )],
        )
        .unwrap_err();
        assert!(err.1.contains("unknown variable $sub"), "{err:?}");
    }

    #[test]
    fn map_hostnames() {
        use lookup_map_entry::Kind::Exact;
        let (ls, _) = build(
            &[],
            &[map(
                vec![
                    entry(Exact, "example.com", "exact"),
                    entry(Exact, "*.example.com", "star"),
                    entry(Exact, ".example.org", "dot"),
                    entry(Exact, "www.example.*", "tail"),
                ],
                true,
            )],
        )
        .unwrap();
        let Table::Map(t) = &ls[0].table else {
            panic!()
        };
        let mut caps = Captures::default();
        let mut find = |k: &str| lit(t.find(k.as_bytes(), k.as_bytes(), &mut caps).unwrap());
        assert_eq!(find("example.com."), "exact");
        assert_eq!(find("a.b.example.com"), "star");
        assert_eq!(find("example.org"), "dot");
        assert_eq!(find("x.example.org"), "dot");
        assert_eq!(find("www.example.net"), "tail");
        assert_eq!(find("other"), "none");
    }

    #[test]
    fn geo_ranges_delete_and_proxy() {
        let geo = |cidr: &str, value: &str| ir::LookupGeoEntry {
            cidr: cidr.into(),
            value: value.into(),
            ..Default::default()
        };
        let del = |cidr: &str| ir::LookupGeoEntry {
            cidr: cidr.into(),
            delete: true,
            ..Default::default()
        };
        let table = |g: ir::LookupGeo| {
            build(
                &[],
                &[ir::Lookup {
                    name: "g".into(),
                    kind: Some(lookup::Kind::Geo(g)),
                    ..Default::default()
                }],
            )
            .map(|(ls, _)| {
                let Table::Geo(t) = ls.into_vec().remove(0).table else {
                    panic!()
                };
                t
            })
        };
        let t = table(ir::LookupGeo {
            ranges: true,
            default: "d".into(),
            entries: vec![
                geo("10.0.0.0-10.0.255.255", "a"),
                // Inside: splits a.
                geo("10.0.1.0-10.0.1.255", "b"),
                // Spans blocks.
                geo("10.1.255.0-10.2.0.255", "c"),
                // Same as one: replaces its value.
                geo("10.0.1.0-10.0.1.255", "b2"),
                geo("127.0.0.1-127.0.0.1", "lo"),
                del("127.0.0.1-127.0.0.1"),
                // Sharing the start, then the end, of an existing range.
                geo("172.16.0.0-172.16.0.255", "e"),
                geo("172.16.0.0-172.16.0.9", "s"),
                geo("172.16.0.250-172.16.0.255", "t"),
                geo("255.255.255.255-255.255.255.255", "none"),
            ],
            ..Default::default()
        })
        .unwrap();
        let f = |ip: &str| String::from_utf8_lossy(t.find(ip.parse().unwrap())).into_owned();
        assert_eq!(f("10.0.0.9"), "a");
        assert_eq!(f("10.0.1.9"), "b2");
        assert_eq!(f("10.0.2.0"), "a");
        assert_eq!(f("10.0.255.255"), "a");
        assert_eq!(f("10.1.254.255"), "d");
        assert_eq!(f("10.1.255.0"), "c");
        assert_eq!(f("10.2.0.255"), "c");
        assert_eq!(f("10.2.1.0"), "d");
        assert_eq!(f("127.0.0.1"), "d");
        assert_eq!(f("172.16.0.9"), "s");
        assert_eq!(f("172.16.0.10"), "e");
        assert_eq!(f("172.16.0.249"), "e");
        assert_eq!(f("172.16.0.250"), "t");
        assert_eq!(f("::ffff:10.0.0.1"), "a");
        // Not IPv4: 255.255.255.255, as nginx's INADDR_NONE.
        assert_eq!(f("2001:db8::1"), "none");
        // A partial overlap is nginx's error.
        let err = table(ir::LookupGeo {
            ranges: true,
            entries: vec![
                geo("10.0.0.0-10.0.0.100", "a"),
                geo("10.0.0.50-10.0.0.200", "b"),
            ],
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.1.contains("overlaps 10.0.0.0-10.0.0.100"), "{err:?}");
        assert!(
            table(ir::LookupGeo {
                ranges: true,
                entries: vec![geo("10.0.0.9-10.0.0.1", "a")],
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            table(ir::LookupGeo {
                ranges: true,
                entries: vec![geo("10.0.0.0/8", "a")],
                ..Default::default()
            })
            .is_err()
        );
        // CIDR delete: only that network goes.
        let t = table(ir::LookupGeo {
            default: "d".into(),
            entries: vec![
                geo("10.0.0.0/8", "ten"),
                geo("10.1.0.0/16", "ten-one"),
                geo("2001:db8::/32", "doc"),
                del("10.1.0.0/16"),
                del("2001:db8::/32"),
                del("192.168.0.0/16"),
            ],
            proxies: vec!["10.0.0.0/8".into()],
            proxy_recursive: true,
            ..Default::default()
        })
        .unwrap();
        let f = |ip: &str| String::from_utf8_lossy(t.find(ip.parse().unwrap())).into_owned();
        assert_eq!(f("10.1.0.1"), "ten");
        assert_eq!(f("2001:db8::1"), "d");
        let p = t.proxy.as_ref().unwrap();
        assert!(
            p.recursive
                && p.trusted("10.9.9.9".parse().unwrap())
                && &*p.header == b"x-forwarded-for"
        );
        assert!(
            table(ir::LookupGeo {
                proxies: vec!["nope".into()],
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn geo_longest_prefix() {
        let geo = |cidr: &str, value: &str| ir::LookupGeoEntry {
            cidr: cidr.into(),
            value: value.into(),
            ..Default::default()
        };
        let (ls, _) = build(
            &[],
            &[ir::Lookup {
                name: "g".into(),
                source: String::new(),
                kind: Some(lookup::Kind::Geo(ir::LookupGeo {
                    entries: vec![
                        geo("10.0.0.0/8", "ten"),
                        geo("10.1.0.0/16", "ten-one"),
                        geo("2001:db8::/32", "doc"),
                        geo("255.255.255.255", "none"),
                    ],
                    default: "other".into(),
                    ..Default::default()
                })),
            }],
        )
        .unwrap();
        let Table::Geo(t) = &ls[0].table else {
            panic!()
        };
        let f = |ip: &str| String::from_utf8_lossy(t.find(ip.parse().unwrap())).into_owned();
        assert_eq!(f("10.1.2.3"), "ten-one");
        assert_eq!(f("10.2.0.1"), "ten");
        assert_eq!(f("::ffff:10.1.0.1"), "ten-one");
        assert_eq!(f("2001:db8::1"), "doc");
        assert_eq!(f("192.0.2.1"), "other");
        assert_eq!(t.find_none(), b"none");
    }

    #[test]
    fn split_matches_nginx() {
        // Values of nginx's ngx_murmur_hash2.
        assert_eq!(murmur2(b""), 0);
        assert_eq!(murmur2(b"a"), 0x92685f5e);
        assert_eq!(murmur2(b"abcd"), 0x26873021);
        assert_eq!(murmur2(b"abcde"), 0x5f09a8de);
        assert_eq!(murmur2(b"127.0.0.1AAA"), 0xb5fc5e4b);
        let part = |bp: u32, v: &str| ir::LookupSplitPart {
            basis_points: bp,
            value: v.into(),
        };
        let (ls, _) = build(
            &[],
            &[ir::Lookup {
                name: "s".into(),
                source: "$remote_addr".into(),
                kind: Some(lookup::Kind::Split(ir::LookupSplit {
                    parts: vec![part(5000, "a"), part(2500, "b"), part(0, "c")],
                })),
            }],
        )
        .unwrap();
        let Table::Split(t) = &ls[0].table else {
            panic!()
        };
        assert_eq!(t.find(0), b"a");
        assert_eq!(t.find(0x7fff_fffe), b"a");
        assert_eq!(t.find(0x8000_0000), b"b");
        assert_eq!(t.find(u32::MAX), b"c");
    }

    #[test]
    fn names_and_order() {
        let mut l = map(vec![], false);
        l.name = "host".into();
        assert!(build(&[], &[l]).is_err());
        let a = ir::Lookup {
            name: "a".into(),
            source: "$b".into(),
            ..map(vec![], false)
        };
        let b = ir::Lookup {
            name: "b".into(),
            source: "$a".into(),
            ..map(vec![], false)
        };
        // $b is not defined before a.
        assert!(build(&[], &[a, b.clone()]).is_err());
        let a = ir::Lookup {
            name: "a".into(),
            ..map(vec![], false)
        };
        let (_, names) = build(&[], &[a, b]).unwrap();
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn geoip_lookups() {
        use ir::lookup_geoip::Field;
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/");
        let geoip = |name: &str, file: &str, field: Field, proxies: &[&str]| ir::Lookup {
            name: name.into(),
            source: String::new(),
            kind: Some(lookup::Kind::Geoip(ir::LookupGeoip {
                path: format!("{dir}{file}"),
                field: field as i32,
                proxies: proxies.iter().map(|p| (*p).into()).collect(),
                proxy_recursive: true,
            })),
        };
        let (ls, _) = build(
            &[],
            &[
                geoip("cc", "country.mmdb", Field::CountryCode, &["10.0.0.0/8"]),
                geoip("cn", "country.mmdb", Field::CountryName, &[]),
                geoip("org", "asn.mmdb", Field::Org, &[]),
            ],
        )
        .unwrap();
        let (Table::Geoip(a), Table::Geoip(b), Table::Geoip(c)) =
            (&ls[0].table, &ls[1].table, &ls[2].table)
        else {
            panic!("tables");
        };
        // One reader per file.
        assert!(Arc::ptr_eq(&a.db, &b.db) && !Arc::ptr_eq(&a.db, &c.db));
        let ri = a.proxy.as_ref().unwrap();
        assert!(
            ri.recursive
                && ri.trusted("10.9.9.9".parse().unwrap())
                && &*ri.header == b"x-forwarded-for"
        );
        assert!(b.proxy.is_none() && b.field == Field::CountryName);
        let err = |l| build(&[], &[l]).unwrap_err();
        let (f, e) = err(geoip("x", "none.mmdb", Field::City, &[]));
        assert!(
            f == "lookups[0].geoip.path" && e.contains("none.mmdb"),
            "{f} {e}"
        );
        assert_eq!(
            err(geoip("x", "city.mmdb", Field::Unspecified, &[])).0,
            "lookups[0].geoip.field"
        );
        assert_eq!(
            err(geoip("x", "city.mmdb", Field::City, &["bogus"])).0,
            "lookups[0].geoip.proxies[0]"
        );
    }

    #[test]
    fn json_lookups() {
        let json =
            |source: &str, path: Vec<Option<lookup_json_step::Step>>, max_depth| ir::Lookup {
                name: "v".into(),
                source: source.into(),
                kind: Some(lookup::Kind::Json(ir::LookupJson {
                    path: path
                        .into_iter()
                        .map(|step| ir::LookupJsonStep { step })
                        .collect(),
                    max_depth,
                })),
            };
        let key = |k: &str| Some(lookup_json_step::Step::Key(k.into()));
        let ls = build(
            &[],
            &[json(
                "$arg_j",
                vec![key("a"), Some(lookup_json_step::Step::Index(2))],
                0,
            )],
        )
        .unwrap()
        .0;
        let Table::Json(t) = &ls[0].table else {
            panic!()
        };
        assert_eq!(
            *t.path,
            [JsonStep::Key(b"a".as_slice().into()), JsonStep::Index(2)]
        );
        assert_eq!(t.max_depth, 32);
        let ls = build(&[], &[json("$arg_j", vec![key("a")], 256)])
            .unwrap()
            .0;
        let Table::Json(t) = &ls[0].table else {
            panic!()
        };
        assert_eq!(t.max_depth, 256);
        let err = |l| build(&[], &[l]).unwrap_err();
        assert_eq!(err(json("", vec![key("a")], 0)).0, "lookups[0].source");
        assert_eq!(err(json("$arg_j", vec![], 0)).0, "lookups[0].json.path");
        assert_eq!(
            err(json("$arg_j", vec![key("a"), None], 0)).0,
            "lookups[0].json.path[1]"
        );
        assert_eq!(
            err(json("$arg_j", vec![key("a")], 257)).0,
            "lookups[0].json.max_depth"
        );
    }
}
