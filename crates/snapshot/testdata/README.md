# GeoIP fixtures

Small MaxMind DB files written with github.com/maxmind/mmdbwriter v1.2.0.
The nginx geoip conformance case reads the same files, so the expected
values come from nginx 1.31.10 itself.

| File | Type | Records |
|---|---|---|
| country.mmdb | GeoLite2-Country, IPv6 | 127.0.0.0/24 KR, 10.1.0.0/16 DE, 10.2.0.0/16 XK (no alpha-3), 2001:db8::/32 US |
| city.mmdb | GeoLite2-City, IPv6 | 127.0.0.0/24 Seoul, 10.1.0.0/16 Mountain View (metro_code 807), 10.2.0.0/16 country only, 2001:db8::/32 Tokyo |
| asn.mmdb | GeoLite2-ASN, IPv6 | 127.0.0.0/24 autonomous_system_organization, 10.1.0.0/16 isp, 10.2.0.0/16 a numeric autonomous_system_organization and domain, 2001:db8::/32 organization |
| country4.mmdb | GeoLite2-Country, IPv4 | 127.0.0.0/24 CA |
