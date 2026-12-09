use anyhow::{Context, Result};
use md5::{Digest, Md5};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

pub struct FetchOptions {
    pub user_agent: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
    pub proxy: Option<String>,
    pub max_body: usize,
}

pub struct Fetcher {
    client: reqwest::Client,
    max_body: usize,
}

/// A fetched page plus everything the matchers look at, parsed once.
#[derive(Debug, Clone)]
pub struct Page {
    pub url: Url,
    pub status: u16,
    pub reason: String,
    /// Header names are lowercase; repeated headers stay separate entries.
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub size: usize,
    pub md5: String,
    pub ip: Option<IpAddr>,
    pub title: Option<String>,
    /// (name/property/http-equiv lowercased, content)
    pub meta: Vec<(String, String)>,
    pub scripts: Vec<String>,
    pub cookies: Vec<String>,
    pub icon: Option<String>,
}

impl Fetcher {
    pub fn new(opts: &FetchOptions) -> Result<Self> {
        let mut headers = HeaderMap::new();
        for (k, v) in &opts.headers {
            headers.insert(
                HeaderName::from_bytes(k.as_bytes()).with_context(|| format!("bad header name '{k}'"))?,
                HeaderValue::from_str(v).with_context(|| format!("bad header value for '{k}'"))?,
            );
        }
        // Redirects are followed by hand so every hop can be recorded, and
        // certificate errors are ignored: fingerprinting a misconfigured host
        // is a normal use.
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(opts.timeout)
            .connect_timeout(opts.timeout.min(Duration::from_secs(10)))
            .user_agent(&opts.user_agent)
            .default_headers(headers)
            .tls_danger_accept_invalid_certs(true)
            .cookie_store(true);
        if let Some(p) = &opts.proxy {
            builder = builder.proxy(reqwest::Proxy::all(p).context("bad proxy URL")?);
        }
        Ok(Self {
            client: builder.build()?,
            max_body: opts.max_body,
        })
    }

    pub async fn get(&self, url: &Url) -> Result<Page> {
        let mut resp = self.client.get(url.clone()).send().await.map_err(describe_error)?;
        let status = resp.status();
        let ip = resp.remote_addr().map(|a| a.ip());
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();

        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(describe_error)? {
            buf.extend_from_slice(&chunk);
            if buf.len() >= self.max_body {
                buf.truncate(self.max_body);
                break;
            }
        }
        let content_type = headers
            .iter()
            .find(|(k, _)| k == "content-type")
            .map(|(_, v)| v.as_str());
        let body = decode(&buf, content_type);

        Ok(Page::build(
            url.clone(),
            status.as_u16(),
            status.canonical_reason().unwrap_or("").to_string(),
            headers,
            body,
            &buf,
            ip,
        ))
    }
}

/// reqwest's top-level error text is terse ("error sending request"); the
/// useful part (DNS failure, refused, TLS) is the innermost source.
fn describe_error(e: reqwest::Error) -> anyhow::Error {
    if e.is_timeout() {
        return anyhow::anyhow!("timed out");
    }
    let e = e.without_url();
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg = s.to_string();
        src = s.source();
    }
    anyhow::anyhow!(msg)
}

fn decode(bytes: &[u8], content_type: Option<&str>) -> String {
    static META_CHARSET: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)<meta[^>]+charset\s*=\s*["']?([\w-]+)"#).unwrap());
    let label = content_type
        .and_then(|ct| {
            ct.split(';')
                .filter_map(|p| p.trim().strip_prefix("charset=").or_else(|| p.trim().strip_prefix("Charset=")))
                .next()
                .map(|s| s.trim_matches('"').to_string())
        })
        .or_else(|| {
            let head = String::from_utf8_lossy(&bytes[..bytes.len().min(2048)]);
            META_CHARSET.captures(&head).map(|c| c[1].to_string())
        });
    let enc = label
        .and_then(|l| encoding_rs::Encoding::for_label(l.as_bytes()))
        .unwrap_or(encoding_rs::UTF_8);
    enc.decode(bytes).0.into_owned()
}

static TITLE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static META_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<meta\s([^>]*)>").unwrap());
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<link\s([^>]*)>").unwrap());
static SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<script\s([^>]*)>").unwrap());
static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#).unwrap()
});
static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static REFRESH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)^\s*\d*\s*[;,]?\s*url\s*=\s*['"]?([^'"]+)"#).unwrap());

fn attrs(tag: &str) -> Vec<(String, String)> {
    ATTR_RE
        .captures_iter(tag)
        .map(|c| {
            let v = c.get(2).or(c.get(3)).or(c.get(4)).map_or("", |m| m.as_str());
            (c[1].to_ascii_lowercase(), unescape(v))
        })
        .collect()
}

fn attr<'a>(list: &'a [(String, String)], name: &str) -> Option<&'a str> {
    list.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// Decodes the handful of HTML entities that show up in titles and attributes.
pub fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest[..rest.len().min(12)].find(';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => ent
                .strip_prefix("#x")
                .or_else(|| ent.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

impl Page {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        url: Url,
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: String,
        raw: &[u8],
        ip: Option<IpAddr>,
    ) -> Self {
        let title = TITLE_RE
            .captures(&body)
            .map(|c| WS_RE.replace_all(&unescape(&c[1]), " ").trim().to_string())
            .filter(|t| !t.is_empty());

        let mut meta = Vec::new();
        for c in META_RE.captures_iter(&body) {
            let a = attrs(&c[1]);
            let key = attr(&a, "name")
                .or_else(|| attr(&a, "property"))
                .or_else(|| attr(&a, "http-equiv"));
            if let (Some(k), Some(v)) = (key, attr(&a, "content")) {
                meta.push((k.to_ascii_lowercase(), v.to_string()));
            }
        }

        let scripts = SCRIPT_RE
            .captures_iter(&body)
            .filter_map(|c| attr(&attrs(&c[1]), "src").map(str::to_string))
            .collect();

        let icon = LINK_RE.captures_iter(&body).find_map(|c| {
            let a = attrs(&c[1]);
            let rel = attr(&a, "rel")?.to_ascii_lowercase();
            if rel.split_whitespace().any(|r| r == "icon") {
                attr(&a, "href").map(str::to_string)
            } else {
                None
            }
        });

        let cookies = headers
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .map(|(_, v)| v.clone())
            .collect();

        Page {
            url,
            status,
            reason,
            headers,
            body,
            size: raw.len(),
            md5: hex(&Md5::digest(raw)),
            ip,
            title,
            meta,
            scripts,
            cookies,
            icon,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn raw_headers(&self) -> String {
        self.headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect()
    }

    pub fn redirect_target(&self) -> Option<Url> {
        if (300..400).contains(&self.status) {
            self.header("location").and_then(|l| self.url.join(l.trim()).ok())
        } else {
            None
        }
    }

    pub fn meta_refresh_target(&self) -> Option<Url> {
        let content = self
            .meta
            .iter()
            .find(|(k, _)| k == "refresh")
            .map(|(_, v)| v.as_str())?;
        let target = REFRESH_RE.captures(content)?;
        self.url.join(target[1].trim()).ok()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
pub fn test_page(url: &str, status: u16, headers: &[(&str, &str)], body: &str) -> Page {
    Page::build(
        Url::parse(url).unwrap(),
        status,
        "OK".into(),
        headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
            .collect(),
        body.to_string(),
        body.as_bytes(),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_page_parts() {
        let body = r#"<html><head><title>  Hello &amp;
            World </title>
            <meta name="Generator" content="WordPress 6.4.2">
            <meta http-equiv="refresh" content="0; url=/next">
            <link rel="shortcut icon" href="/static/fav.ico">
            <script src='/js/jquery-3.6.0.min.js'></script></head></html>"#;
        let p = test_page("http://example.com/a/", 200, &[("Set-Cookie", "sid=1; HttpOnly")], body);
        assert_eq!(p.title.as_deref(), Some("Hello & World"));
        assert_eq!(p.meta[0], ("generator".into(), "WordPress 6.4.2".into()));
        assert_eq!(p.scripts, vec!["/js/jquery-3.6.0.min.js"]);
        assert_eq!(p.icon.as_deref(), Some("/static/fav.ico"));
        assert_eq!(p.cookies, vec!["sid=1; HttpOnly"]);
        assert_eq!(p.meta_refresh_target().unwrap().as_str(), "http://example.com/next");
    }

    #[test]
    fn unescapes_entities() {
        assert_eq!(unescape("a &lt;b&gt; &#39;c&#x27; & d"), "a <b> 'c' & d");
    }

    #[test]
    fn decodes_latin1() {
        assert_eq!(decode(&[0x63, 0x61, 0x66, 0xe9], Some("text/html; charset=ISO-8859-1")), "café");
    }
}
