//! Offline IP geolocation and ASN lookup from MaxMind-format (.mmdb)
//! databases: MaxMind GeoLite2/GeoIP2 or DB-IP Lite. Nothing leaves the
//! machine.

use anyhow::{Context, Result};
use maxminddb::{Mmap, Reader, geoip2};
use serde::Serialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Location databases, best first: a city database also holds the country.
const LOCATION_DBS: &[&str] = &[
    "GeoIP2-City.mmdb",
    "GeoLite2-City.mmdb",
    "dbip-city-lite.mmdb",
    "GeoIP2-Country.mmdb",
    "GeoLite2-Country.mmdb",
    "dbip-country-lite.mmdb",
];
const ASN_DBS: &[&str] = &["GeoLite2-ASN.mmdb", "GeoIP2-ASN.mmdb", "dbip-asn-lite.mmdb"];

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = std::env::var_os("WEBWHORL_GEOIP_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(Path::new(&home).join(".local/share/webwhorl"));
        dirs.push(Path::new(&home).join(".local/share/GeoIP"));
    }
    for d in ["/usr/local/share/GeoIP", "/usr/share/GeoIP", "/var/lib/GeoIP", "/opt/homebrew/var/GeoIP"] {
        dirs.push(PathBuf::from(d));
    }
    dirs
}

fn discover(names: &[&str]) -> Option<PathBuf> {
    let dirs = search_dirs();
    names
        .iter()
        .flat_map(|n| dirs.iter().map(move |d| d.join(n)))
        .find(|p| p.is_file())
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct GeoInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

impl GeoInfo {
    pub fn is_empty(&self) -> bool {
        *self == GeoInfo::default()
    }

    /// "Los Angeles, California, United States"
    pub fn place(&self) -> Option<String> {
        let parts: Vec<&str> = [&self.city, &self.region, &self.country]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// "AS13335 Cloudflare, Inc."
    pub fn network(&self) -> Option<String> {
        match (self.asn, &self.org) {
            (Some(n), Some(o)) => Some(format!("AS{n} {o}")),
            (Some(n), None) => Some(format!("AS{n}")),
            (None, Some(o)) => Some(o.clone()),
            (None, None) => None,
        }
    }
}

pub struct Geo {
    location: Option<(PathBuf, Reader<Mmap>)>,
    asn: Option<(PathBuf, Reader<Mmap>)>,
}

fn open(path: &Path) -> Result<Reader<Mmap>> {
    if !path.is_file() {
        anyhow::bail!("GeoIP database {} not found", path.display());
    }
    // SAFETY: the database is opened read-only; the usual mmap caveat is
    // that another process truncating the file mid-scan could fault us,
    // which database updaters avoid by replacing the file atomically.
    unsafe { Reader::open_mmap(path) }.with_context(|| format!("reading GeoIP database {}", path.display()))
}

impl Geo {
    pub fn disabled() -> Self {
        Self { location: None, asn: None }
    }

    /// Explicit paths must open; without one, well-known locations are tried.
    pub fn load(location: Option<&Path>, asn: Option<&Path>) -> Result<Self> {
        let location = match location {
            Some(p) => Some(p.to_path_buf()),
            None => discover(LOCATION_DBS),
        };
        let asn = match asn {
            Some(p) => Some(p.to_path_buf()),
            None => discover(ASN_DBS),
        };
        Ok(Self {
            location: location.map(|p| open(&p).map(|r| (p, r))).transpose()?,
            asn: asn.map(|p| open(&p).map(|r| (p, r))).transpose()?,
        })
    }

    pub fn sources(&self) -> Vec<&Path> {
        self.location.iter().chain(&self.asn).map(|(p, _)| p.as_path()).collect()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<GeoInfo> {
        let mut info = GeoInfo::default();
        if let Some((_, r)) = &self.location
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(rec)) = res.decode::<geoip2::City>()
        {
            info.country_code = rec.country.iso_code.map(str::to_string);
            info.country = rec.country.names.english.map(str::to_string);
            info.region = rec
                .subdivisions
                .first()
                .and_then(|s| s.names.english)
                .map(str::to_string);
            info.city = rec.city.names.english.map(str::to_string);
        }
        if let Some((_, r)) = &self.asn
            && let Ok(res) = r.lookup(ip)
            && let Ok(Some(rec)) = res.decode::<geoip2::Asn>()
        {
            info.asn = rec.autonomous_system_number;
            info.org = rec.autonomous_system_organization.map(str::to_string);
        }
        (!info.is_empty()).then_some(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_place_and_network() {
        let g = GeoInfo {
            country_code: Some("US".into()),
            country: Some("United States".into()),
            city: Some("Ashburn".into()),
            asn: Some(15133),
            org: Some("Edgecast".into()),
            ..Default::default()
        };
        assert_eq!(g.place().unwrap(), "Ashburn, United States");
        assert_eq!(g.network().unwrap(), "AS15133 Edgecast");
    }
}
