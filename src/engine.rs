use crate::http::{Fetcher, Page};
use crate::plugin::{Capture, Matcher, Pattern, Plugin, Search, category_rank};
use futures::StreamExt;
use regex::Captures;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RedirectMode {
    Never,
    HttpOnly,
    MetaOnly,
    SameSite,
    Always,
}

pub struct ScanOptions {
    pub aggression: u8,
    pub redirect: RedirectMode,
    pub max_redirects: usize,
    /// Report the built-in Headers and Favicon rows (off when a plugin
    /// filter leaves out the info category).
    pub extras: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hop {
    pub url: String,
    pub status: u16,
    pub reason: String,
    pub location: String,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Detection {
    pub name: String,
    pub category: String,
    #[serde(skip)]
    pub label: String,
    /// Position of the plugin in load order; orders the info rows.
    #[serde(skip)]
    pub rank: usize,
    pub certainty: u8,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub version: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub string: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub module: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub account: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    #[serde(skip)]
    pub description: String,
}

impl Detection {
    /// Everything reported, in the order brief output shows it.
    pub fn values(&self) -> impl Iterator<Item = &String> {
        self.version
            .iter()
            .chain(&self.os)
            .chain(&self.string)
            .chain(&self.account)
            .chain(&self.module)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    pub elapsed_ms: u64,
    pub requests: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<Hop>,
    pub detections: Vec<Detection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo: Option<crate::geo::GeoInfo>,
}

/// One successful matcher evaluation, before merging into a Detection.
struct Hit {
    certainty: u8,
    version: Option<String>,
    string: Option<String>,
    module: Option<String>,
    os: Option<String>,
    account: Option<String>,
    evidence: String,
}

fn items<'a>(page: &'a Page, search: &Search) -> Vec<Cow<'a, str>> {
    match search {
        Search::Body | Search::Favicon => vec![Cow::Borrowed(page.body.as_str())],
        Search::Headers => vec![Cow::Owned(page.raw_headers())],
        Search::Header(name) => page
            .headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| Cow::Borrowed(v.as_str()))
            .collect(),
        Search::Title => page.title.iter().map(|t| Cow::Borrowed(t.as_str())).collect(),
        Search::Url => vec![Cow::Borrowed(page.url.as_str())],
        Search::Cookie => page.cookies.iter().map(|c| Cow::Borrowed(c.as_str())).collect(),
        Search::Meta(name) => page
            .meta
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| Cow::Borrowed(v.as_str()))
            .collect(),
        Search::Script => page.scripts.iter().map(|s| Cow::Borrowed(s.as_str())).collect(),
    }
}

fn capture(c: &Option<Capture>, caps: Option<&Captures>) -> Option<String> {
    match c {
        None => None,
        Some(Capture::Literal(s)) => Some(s.clone()),
        Some(Capture::Group(n)) => caps
            .and_then(|c| c.get(*n))
            .map(|m| m.as_str().trim().to_string())
            .filter(|s| !s.is_empty()),
    }
}

fn hit(m: &Matcher, caps: Option<&Captures>, evidence: String) -> Hit {
    Hit {
        certainty: m.certainty,
        version: capture(&m.version, caps),
        string: capture(&m.string, caps),
        module: capture(&m.module, caps),
        os: capture(&m.os, caps),
        account: capture(&m.account, caps),
        evidence,
    }
}

/// Runs one matcher against one page. `soft404` is the status a nonexistent
/// path returned; status-only matchers that would also match it are skipped.
fn evaluate(m: &Matcher, page: &Page, soft404: Option<u16>, out: &mut Vec<Hit>) {
    if let Some(st) = m.status
        && page.status != st
    {
        return;
    }
    let evidence = m.describe();
    match &m.pattern {
        Pattern::None => {
            if soft404 != m.status {
                out.push(hit(m, None, evidence));
            }
        }
        Pattern::Md5(h) => {
            if page.md5 == *h {
                out.push(hit(m, None, evidence));
            }
        }
        Pattern::Text(t) => {
            if items(page, &m.search).iter().any(|i| i.contains(t.as_str())) {
                out.push(hit(m, None, evidence));
            }
        }
        Pattern::Regex(re) => {
            for item in items(page, &m.search) {
                let mut found = false;
                for caps in re.captures_iter(&item) {
                    if let Some(ex) = &m.exclude
                        && ex.is_match(&caps[0])
                    {
                        continue;
                    }
                    out.push(hit(m, Some(&caps), evidence.clone()));
                    found = true;
                    if !m.all {
                        break;
                    }
                }
                if found && !m.all {
                    break;
                }
            }
        }
    }
}

fn push_unique(v: &mut Vec<String>, s: Option<String>) {
    if let Some(s) = s
        && !v.contains(&s)
    {
        v.push(s);
    }
}

fn merge(dets: &mut HashMap<String, Detection>, rank: usize, p: &Plugin, hits: Vec<Hit>) {
    if hits.is_empty() {
        return;
    }
    let d = dets.entry(p.name.clone()).or_insert_with(|| Detection {
        name: p.name.clone(),
        label: p.display_label().to_string(),
        rank,
        category: p.category.clone(),
        description: p.description.clone(),
        ..Default::default()
    });
    for h in hits {
        d.certainty = d.certainty.max(h.certainty);
        push_unique(&mut d.version, h.version);
        push_unique(&mut d.string, h.string);
        push_unique(&mut d.module, h.module);
        push_unique(&mut d.os, h.os);
        push_unique(&mut d.account, h.account);
        push_unique(&mut d.evidence, Some(h.evidence));
    }
}

/// Response headers that almost every server sends or that other plugins
/// already report; whatever is left is shown as "uncommon".
const COMMON_HEADERS: &[&str] = &[
    "accept-ranges", "access-control-allow-credentials", "access-control-allow-headers",
    "access-control-allow-methods", "access-control-allow-origin", "access-control-expose-headers",
    "access-control-max-age", "age", "alt-svc", "cache-control", "cf-cache-status", "cf-ray",
    "connection", "content-disposition", "content-encoding", "content-language", "content-length",
    "content-security-policy", "content-security-policy-report-only", "content-type",
    "cross-origin-embedder-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "date", "etag", "expect-ct", "expires", "keep-alive", "last-modified", "link", "location",
    "nel", "origin-agent-cluster", "p3p", "permissions-policy", "pragma", "referrer-policy",
    "report-to", "reporting-endpoints", "server", "server-timing", "set-cookie",
    "strict-transport-security", "timing-allow-origin", "transfer-encoding", "upgrade", "vary",
    "via", "x-cache", "x-content-type-options", "x-frame-options", "x-powered-by",
    "x-ua-compatible", "x-xss-protection",
];

fn uncommon_headers(page: &Page) -> Option<Detection> {
    let mut names: Vec<String> = Vec::new();
    for (k, _) in &page.headers {
        if !COMMON_HEADERS.contains(&k.as_str()) && !names.contains(k) {
            names.push(k.clone());
        }
    }
    (!names.is_empty()).then(|| Detection {
        name: "UncommonHeaders".into(),
        label: "Headers".into(),
        rank: usize::MAX,
        category: "info".into(),
        certainty: 100,
        string: names,
        description: "Response headers that are not commonly seen".into(),
        ..Default::default()
    })
}

pub struct Scanner {
    fetcher: Fetcher,
    plugins: Arc<Vec<Plugin>>,
    opts: ScanOptions,
}

pub fn normalize_target(t: &str) -> Result<Url, String> {
    let t = t.trim();
    let with_scheme = if t.contains("://") {
        t.to_string()
    } else if t.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("http://[{t}]")
    } else {
        format!("http://{t}")
    };
    let url = Url::parse(&with_scheme).map_err(|e| format!("invalid target: {e}"))?;
    match url.scheme() {
        "http" | "https" if url.host().is_some() => Ok(url),
        "http" | "https" => Err("invalid target: no host".into()),
        s => Err(format!("unsupported scheme '{s}'")),
    }
}

fn same_site(a: &Url, b: &Url) -> bool {
    a.host_str() == b.host_str()
}

impl Scanner {
    pub fn new(fetcher: Fetcher, plugins: Vec<Plugin>, opts: ScanOptions) -> Self {
        Self { fetcher, plugins: Arc::new(plugins), opts }
    }

    pub async fn scan(&self, target: &str) -> ScanResult {
        let start = Instant::now();
        let mut res = ScanResult {
            target: target.to_string(),
            url: None,
            status: None,
            status_text: None,
            ip: None,
            size: None,
            elapsed_ms: 0,
            requests: 0,
            redirects: Vec::new(),
            detections: Vec::new(),
            error: None,
            geo: None,
        };
        match normalize_target(target) {
            Ok(url) => {
                if let Err(e) = self.scan_url(url, &mut res).await {
                    res.error = Some(e);
                }
            }
            Err(e) => res.error = Some(e),
        }
        res.elapsed_ms = start.elapsed().as_millis() as u64;
        res
    }

    async fn follow(&self, start: Url, res: &mut ScanResult) -> Result<Page, String> {
        let mut url = start;
        let mut seen = HashSet::new();
        loop {
            seen.insert(url.clone());
            res.requests += 1;
            let page = self.fetcher.get(&url).await.map_err(|e| format!("{e:#}"))?;
            let next = page
                .redirect_target()
                .map(|u| (u, "http"))
                .or_else(|| page.meta_refresh_target().map(|u| (u, "meta-refresh")));
            let Some((next, kind)) = next else { return Ok(page) };
            let allowed = match self.opts.redirect {
                RedirectMode::Never => false,
                RedirectMode::HttpOnly => kind == "http",
                RedirectMode::MetaOnly => kind == "meta-refresh",
                RedirectMode::SameSite => same_site(&url, &next),
                RedirectMode::Always => true,
            };
            let followable = matches!(next.scheme(), "http" | "https");
            if !allowed || !followable || seen.contains(&next) || res.redirects.len() >= self.opts.max_redirects {
                return Ok(page);
            }
            res.redirects.push(Hop {
                url: url.to_string(),
                status: page.status,
                reason: page.reason.clone(),
                location: next.to_string(),
                kind,
            });
            url = next;
        }
    }

    async fn scan_url(&self, start: Url, res: &mut ScanResult) -> Result<(), String> {
        let page = self.follow(start, res).await?;
        res.url = Some(page.url.to_string());
        res.status = Some(page.status);
        res.status_text = Some(page.reason.clone());
        res.ip = page.ip.map(|i| i.to_string());
        res.size = Some(page.size);

        let mut dets: HashMap<String, Detection> = HashMap::new();
        for (rank, p) in self.plugins.iter().enumerate() {
            let mut hits = Vec::new();
            for m in p.matches.iter().filter(|m| !m.is_aggressive()) {
                evaluate(m, &page, None, &mut hits);
            }
            merge(&mut dets, rank, p, hits);
        }

        if self.opts.aggression >= 3 {
            self.aggressive(&page, &mut dets, res).await;
        }

        let mut list: Vec<Detection> = dets.into_values().collect();
        if self.opts.extras {
            list.extend(uncommon_headers(&page));
        }
        list.sort_by(|a, b| {
            let by_name = || a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase());
            category_rank(&a.category).cmp(&category_rank(&b.category)).then_with(|| {
                if a.category == "info" { a.rank.cmp(&b.rank) } else { by_name() }
            })
        });
        res.detections = list;
        Ok(())
    }

    /// Level 3 runs the extra-request matchers of plugins that already
    /// matched passively; level 4 runs them for every plugin.
    async fn aggressive(&self, page: &Page, dets: &mut HashMap<String, Detection>, res: &mut ScanResult) {
        let favicon = page
            .icon
            .as_deref()
            .and_then(|i| page.url.join(i).ok())
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .unwrap_or_else(|| page.url.join("/favicon.ico").unwrap());
        let target_of = |m: &Matcher| -> Option<Url> {
            match &m.url {
                Some(u) => page.url.join(u).ok(),
                None if m.search == Search::Favicon => Some(favicon.clone()),
                None => None,
            }
        };

        let candidates: Vec<(usize, &Plugin)> = self
            .plugins
            .iter()
            .enumerate()
            .filter(|(_, p)| p.has_aggressive() && (self.opts.aggression >= 4 || dets.contains_key(&p.name)))
            .collect();

        let mut urls: BTreeSet<Url> = candidates
            .iter()
            .flat_map(|(_, p)| p.matches.iter().filter(|m| m.is_aggressive()))
            .filter_map(&target_of)
            .collect();
        urls.insert(favicon.clone());

        let needs_probe = candidates
            .iter()
            .flat_map(|(_, p)| &p.matches)
            .any(|m| m.is_aggressive() && matches!(m.pattern, Pattern::None));
        let probe = needs_probe.then(|| {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            page.url.join(&format!("/webwhorl-{nonce:x}.html")).unwrap()
        });
        urls.extend(probe.clone());

        res.requests += urls.len();
        let pages: HashMap<Url, Page> = futures::stream::iter(urls)
            .map(|u| async move {
                let p = self.fetcher.get(&u).await.ok();
                (u, p)
            })
            .buffer_unordered(8)
            .filter_map(|(u, p)| async move { p.map(|p| (u, p)) })
            .collect()
            .await;

        let soft404 = probe.and_then(|u| pages.get(&u)).map(|p| p.status);

        for (rank, p) in candidates {
            let mut hits = Vec::new();
            for m in p.matches.iter().filter(|m| m.is_aggressive()) {
                if let Some(pg) = target_of(m).and_then(|u| pages.get(&u)) {
                    evaluate(m, pg, soft404, &mut hits);
                }
            }
            merge(dets, rank, p, hits);
        }

        if let Some(icon) = pages.get(&favicon).filter(|p| self.opts.extras && p.status == 200 && p.size > 0) {
            dets.insert(
                "Favicon".into(),
                Detection {
                    name: "Favicon".into(),
                    label: "Favicon".into(),
                    rank: usize::MAX - 1,
                    category: "info".into(),
                    certainty: 100,
                    string: vec![format!("md5:{}", icon.md5)],
                    description: "MD5 of the site icon, for lookup in fingerprint databases".into(),
                    ..Default::default()
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::test_page;
    use crate::plugin::parse_file;

    fn run(src: &str, page: &Page) -> HashMap<String, Detection> {
        let plugins = parse_file(src, "test").unwrap();
        let mut dets = HashMap::new();
        for (rank, p) in plugins.iter().enumerate() {
            let mut hits = Vec::new();
            for m in &p.matches {
                evaluate(m, page, None, &mut hits);
            }
            merge(&mut dets, rank, p, hits);
        }
        dets
    }

    #[test]
    fn header_regex_with_version() {
        let page = test_page("http://x/", 200, &[("Server", "nginx/1.25.3")], "");
        let d = run(
            r#"[[plugin]]
               name = "nginx"
               matches = [ { search = "header:server", regex = '^nginx(?:/([\d.]+))?', version = 1 } ]"#,
            &page,
        );
        assert_eq!(d["nginx"].version, vec!["1.25.3"]);
    }

    #[test]
    fn all_collects_every_match_and_respects_exclude() {
        let page = test_page("http://x/", 200, &[], "a@b.com logo@2x.png c@d.org a@b.com");
        let d = run(
            r#"[[plugin]]
               name = "Email"
               matches = [ { regex = '[\w.]+@[\w.]+\.[a-z]+', all = true, string = 0, exclude = '\.png$' } ]"#,
            &page,
        );
        assert_eq!(d["Email"].string, vec!["a@b.com", "c@d.org"]);
    }

    #[test]
    fn certainty_takes_maximum_and_status_gates() {
        let page = test_page("http://x/", 404, &[], "wp-content");
        let d = run(
            r#"[[plugin]]
               name = "WP"
               matches = [
                 { text = "wp-content", certainty = 75 },
                 { text = "wp-content", status = 200 },
               ]"#,
            &page,
        );
        assert_eq!(d["WP"].certainty, 75);
    }

    #[test]
    fn status_only_matcher_skipped_on_soft_404() {
        let plugins = parse_file(
            r#"[[plugin]]
               name = "Admin"
               matches = [ { url = "/admin", status = 200 } ]"#,
            "t",
        )
        .unwrap();
        let page = test_page("http://x/admin", 200, &[], "");
        let mut hits = Vec::new();
        evaluate(&plugins[0].matches[0], &page, Some(200), &mut hits);
        assert!(hits.is_empty());
        evaluate(&plugins[0].matches[0], &page, Some(404), &mut hits);
        assert_eq!(hits.len(), 1);
    }

    /// Every built-in plugin's passive matchers against one page.
    fn builtin_hits(page: &Page) -> HashMap<String, Detection> {
        static PLUGINS: std::sync::LazyLock<Vec<Plugin>> =
            std::sync::LazyLock::new(|| crate::plugin::load_builtin().unwrap());
        let plugins = &*PLUGINS;
        let mut dets = HashMap::new();
        for (rank, p) in plugins.iter().enumerate() {
            let mut hits = Vec::new();
            for m in p.matches.iter().filter(|m| !m.is_aggressive()) {
                evaluate(m, page, None, &mut hits);
            }
            merge(&mut dets, rank, p, hits);
        }
        dets
    }

    #[test]
    fn detects_each_optimizely_product() {
        // (plugin, response headers, body, expected account)
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str, Option<&'a str>);
        let cases: &[Case] = &[
            ("Optimizely-Web-Experimentation", &[],
             r#"<script src="https://cdn.optimizely.com/js/26942930964.js"></script>"#, Some("26942930964")),
            ("Optimizely-Web-Experimentation", &[("Set-Cookie", "optimizelyEndUserId=oeu123; path=/")], "", None),
            ("Optimizely-Performance-Edge", &[],
             r#"<script src="https://cdn.optimizely.com/public/1234567/s/web_project.js"></script>"#, Some("1234567")),
            ("Optimizely-Feature-Experimentation", &[],
             r#"fetch("https://cdn.optimizely.com/datafiles/AbC123xyz.json")"#, Some("AbC123xyz")),
            ("Optimizely-Feature-Experimentation", &[],
             r#"<script src="https://unpkg.com/@optimizely/optimizely-sdk@5.3.0/dist/optimizely.browser.umd.min.js"></script>"#, None),
            ("Optimizely-CMS", &[], r#"<img src="/globalassets/images/hero.jpg">"#, None),
            ("Optimizely-CMS", &[("Set-Cookie", "EPi:NumberOfVisits=1,2026-12-08; path=/")], "", None),
            ("Optimizely-CMS", &[], r#"<h1 data-epi-edit="Heading">Hi</h1>"#, None),
            ("Optimizely-CMS", &[("Content-Security-Policy", "frame-ancestors https://app-opti01saas4uc99p001.cms.optimizely.com")],
             "", Some("app-opti01saas4uc99p001")),
            ("Optimizely-Content-Marketing-Platform", &[],
             r#"<img src="https://images3.cmp.optimizely.com/Zz03NDNh?width=1920">"#, None),
            ("Optimizely-Forms", &[], r#"<form class="EPiServerForms" id="f1"></form>"#, None),
            ("Optimizely-Search-Navigation", &[], r#"<a href="/find_v2/_click?_t_id=abc">result</a>"#, None),
            ("Optimizely-Commerce", &[("Set-Cookie", "EPiServer_Commerce_AnonymousId=3f2a; path=/")], "", None),
            ("Optimizely-Data-Platform", &[],
             r#"<script src="https://d1igp3oop3iho5.cloudfront.net/v2/abc/zaius-min.js"></script>"#, None),
            ("Optimizely-Data-Platform", &[("Content-Security-Policy", "connect-src 'self' *.zaius.com")], "", None),
            ("Wix", &[("Set-Cookie", "_wixCIDX=abc; path=/")], "", None),
            ("Wix", &[("X-Meta-Site-Is-Wix-Site", "1")], "", None),
            ("Optimizely-Product-Recommendations", &[],
             r#"<script src="https://shop.peerius.com/tracker/peerius.page"></script>"#, None),
        ];
        for (name, headers, body, account) in cases {
            let page = test_page("https://shop.test/", 200, headers, body);
            let dets = builtin_hits(&page);
            let d = dets.get(*name).unwrap_or_else(|| panic!("{name} not detected in {body}{headers:?}"));
            if let Some(acct) = account {
                assert!(d.account.iter().any(|a| a == acct), "{name}: account {acct} missing, got {:?}", d.account);
            }
        }
    }

    #[test]
    fn optimizely_mentions_are_not_detections() {
        let page = test_page(
            "https://blog.test/",
            200,
            &[],
            r#"<p>We compared <a href="https://www.optimizely.com/products/">Optimizely</a> and Episerver.</p>"#,
        );
        let dets = builtin_hits(&page);
        let hits: Vec<_> = dets.keys().filter(|k| k.starts_with("Optimizely")).collect();
        assert!(hits.is_empty(), "false positives: {hits:?}");
    }

    #[test]
    fn target_normalization() {
        assert_eq!(normalize_target("example.com").unwrap().as_str(), "http://example.com/");
        assert!(normalize_target("ftp://example.com").is_err());
        assert_eq!(normalize_target("::1").unwrap().as_str(), "http://[::1]/");
    }
}
