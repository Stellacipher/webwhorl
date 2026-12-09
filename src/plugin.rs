//! Plugin (signature) definitions.
//!
//! Plugins are declarative TOML documents. A file holds any number of
//! `[[plugin]]` tables; each plugin has a list of matchers. The built-in set is
//! compiled into the binary from `plugins/*.toml`, and more can be loaded at
//! runtime with `--plugin-dir`.

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;
use serde::Deserialize;
use std::path::Path;

/// Built-in signature files, embedded at compile time.
const BUILTIN: &[(&str, &str)] = &[
    ("info.toml", include_str!("../plugins/info.toml")),
    ("security.toml", include_str!("../plugins/security.toml")),
    ("server.toml", include_str!("../plugins/server.toml")),
    ("language.toml", include_str!("../plugins/language.toml")),
    ("framework.toml", include_str!("../plugins/framework.toml")),
    ("cms.toml", include_str!("../plugins/cms.toml")),
    ("ecommerce.toml", include_str!("../plugins/ecommerce.toml")),
    ("javascript.toml", include_str!("../plugins/javascript.toml")),
    ("analytics.toml", include_str!("../plugins/analytics.toml")),
    ("cdn.toml", include_str!("../plugins/cdn.toml")),
    ("hosting.toml", include_str!("../plugins/hosting.toml")),
    ("apps.toml", include_str!("../plugins/apps.toml")),
    ("widgets.toml", include_str!("../plugins/widgets.toml")),
];

/// Display order and labels for categories.
pub const CATEGORIES: &[(&str, &str)] = &[
    ("info", "Info"),
    ("server", "Web server"),
    ("language", "Language"),
    ("framework", "Framework"),
    ("cms", "CMS"),
    ("ecommerce", "E-commerce"),
    ("apps", "Web apps"),
    ("javascript", "JavaScript"),
    ("analytics", "Analytics"),
    ("widgets", "Widgets"),
    ("cdn", "CDN / Edge"),
    ("hosting", "Hosting"),
    ("security", "Security"),
    ("other", "Other"),
];

pub fn category_rank(cat: &str) -> usize {
    CATEGORIES
        .iter()
        .position(|(c, _)| *c == cat)
        .unwrap_or(CATEGORIES.len())
}

pub fn category_label(cat: &str) -> &str {
    CATEGORIES
        .iter()
        .find(|(c, _)| *c == cat)
        .map(|(_, l)| *l)
        .unwrap_or(cat)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDef {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    plugin: Vec<PluginDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginDef {
    name: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    website: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    matches: Vec<MatchDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MatchDef {
    #[serde(default)]
    search: Option<String>,
    regex: Option<String>,
    text: Option<String>,
    md5: Option<String>,
    status: Option<u16>,
    url: Option<String>,
    certainty: Option<u8>,
    #[serde(default)]
    all: bool,
    exclude: Option<String>,
    version: Option<Capture>,
    string: Option<Capture>,
    module: Option<Capture>,
    os: Option<Capture>,
    account: Option<Capture>,
}

/// Where a reported value comes from: a regex capture group, or a literal.
#[derive(Deserialize, Clone, Debug)]
#[serde(untagged)]
pub enum Capture {
    Group(usize),
    Literal(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Search {
    Body,
    Headers,
    Header(String),
    Title,
    Url,
    Cookie,
    Meta(String),
    Script,
    Favicon,
}

impl Search {
    fn parse(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        Ok(match lower.as_str() {
            "body" => Search::Body,
            "headers" => Search::Headers,
            "title" => Search::Title,
            "url" => Search::Url,
            "cookie" | "cookies" => Search::Cookie,
            "script" | "scripts" => Search::Script,
            "favicon" => Search::Favicon,
            _ => {
                if let Some(h) = lower.strip_prefix("header:") {
                    Search::Header(h.to_string())
                } else if let Some(m) = lower.strip_prefix("meta:") {
                    Search::Meta(m.to_string())
                } else {
                    bail!(
                        "unknown search target '{s}' (expected body, headers, header:<name>, \
                         title, url, cookie, meta:<name>, script or favicon)"
                    )
                }
            }
        })
    }

    pub fn describe(&self) -> String {
        match self {
            Search::Body => "body".into(),
            Search::Headers => "headers".into(),
            Search::Header(h) => format!("header:{h}"),
            Search::Title => "title".into(),
            Search::Url => "url".into(),
            Search::Cookie => "cookie".into(),
            Search::Meta(m) => format!("meta:{m}"),
            Search::Script => "script".into(),
            Search::Favicon => "favicon".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Regex(Regex),
    Text(String),
    Md5(String),
    /// Only a status code condition.
    None,
}

#[derive(Debug, Clone)]
pub struct Matcher {
    pub search: Search,
    pub pattern: Pattern,
    pub status: Option<u16>,
    /// Extra path to request (aggressive matcher).
    pub url: Option<String>,
    pub certainty: u8,
    pub all: bool,
    pub exclude: Option<Regex>,
    pub version: Option<Capture>,
    pub string: Option<Capture>,
    pub module: Option<Capture>,
    pub os: Option<Capture>,
    pub account: Option<Capture>,
}

impl Matcher {
    /// Needs an extra request, so it only runs at aggression 3+.
    pub fn is_aggressive(&self) -> bool {
        self.url.is_some() || self.search == Search::Favicon
    }

    pub fn describe(&self) -> String {
        let mut s = String::new();
        if let Some(u) = &self.url {
            s.push_str(&format!("GET {u} → "));
        }
        match &self.pattern {
            Pattern::Regex(r) => s.push_str(&format!("{} =~ /{}/", self.search.describe(), r.as_str())),
            Pattern::Text(t) => s.push_str(&format!("{} contains \"{t}\"", self.search.describe())),
            Pattern::Md5(m) => s.push_str(&format!("{} md5 = {m}", self.search.describe())),
            Pattern::None => {}
        }
        if let Some(st) = self.status {
            if !matches!(self.pattern, Pattern::None) {
                s.push_str(", ");
            }
            s.push_str(&format!("status = {st}"));
        }
        s
    }
}

#[derive(Debug, Clone)]
pub struct Plugin {
    pub name: String,
    pub label: Option<String>,
    pub description: String,
    pub website: Option<String>,
    pub category: String,
    pub matches: Vec<Matcher>,
    pub source: String,
}

impl Plugin {
    pub fn has_aggressive(&self) -> bool {
        self.matches.iter().any(Matcher::is_aggressive)
    }

    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }
}

pub fn load_builtin() -> Result<Vec<Plugin>> {
    let mut out = Vec::new();
    for (name, src) in BUILTIN {
        out.extend(parse_file(src, &format!("builtin:{name}"))?);
    }
    Ok(out)
}

pub fn load_dir(dir: &Path) -> Result<Vec<Plugin>> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading plugin directory {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    entries.sort();
    let mut out = Vec::new();
    for path in entries {
        let src = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        out.extend(parse_file(&src, &path.display().to_string())?);
    }
    Ok(out)
}

pub fn parse_file(src: &str, origin: &str) -> Result<Vec<Plugin>> {
    let file: FileDef = toml::from_str(src).with_context(|| format!("parsing {origin}"))?;
    let default_cat = file.category.unwrap_or_else(|| "other".into());
    file.plugin
        .into_iter()
        .map(|p| {
            let name = p.name.clone();
            compile_plugin(p, &default_cat, origin)
                .with_context(|| format!("plugin '{name}' in {origin}"))
        })
        .collect()
}

fn compile_plugin(p: PluginDef, default_cat: &str, origin: &str) -> Result<Plugin> {
    if p.name.trim().is_empty() {
        bail!("plugin name is empty");
    }
    if p.matches.is_empty() {
        bail!("plugin has no matchers");
    }
    let matches = p
        .matches
        .into_iter()
        .enumerate()
        .map(|(i, m)| compile_matcher(m).with_context(|| format!("matcher #{}", i + 1)))
        .collect::<Result<Vec<_>>>()?;
    Ok(Plugin {
        name: p.name,
        label: p.label,
        description: p.description,
        website: p.website,
        category: p.category.unwrap_or_else(|| default_cat.to_string()).to_ascii_lowercase(),
        matches,
        source: origin.to_string(),
    })
}

fn compile_matcher(m: MatchDef) -> Result<Matcher> {
    let search = Search::parse(m.search.as_deref().unwrap_or("body"))?;
    let set = [m.regex.is_some(), m.text.is_some(), m.md5.is_some()]
        .iter()
        .filter(|b| **b)
        .count();
    if set > 1 {
        bail!("use only one of regex, text or md5");
    }
    let pattern = if let Some(r) = m.regex {
        Pattern::Regex(Regex::new(&r).map_err(|e| anyhow!("bad regex: {e}"))?)
    } else if let Some(t) = m.text {
        Pattern::Text(t)
    } else if let Some(h) = m.md5 {
        let h = h.to_ascii_lowercase();
        if h.len() != 32 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("md5 must be 32 hex characters");
        }
        Pattern::Md5(h)
    } else if m.status.is_some() {
        Pattern::None
    } else {
        bail!("matcher needs regex, text, md5 or status");
    };

    let groups = match &pattern {
        Pattern::Regex(r) => r.captures_len() - 1,
        _ => 0,
    };
    for (field, cap) in [
        ("version", &m.version),
        ("string", &m.string),
        ("module", &m.module),
        ("os", &m.os),
        ("account", &m.account),
    ] {
        if let Some(Capture::Group(n)) = cap
            && *n > groups
        {
            bail!("{field} = {n}, but the pattern only has {groups} capture group(s)");
        }
    }
    if m.all && !matches!(pattern, Pattern::Regex(_)) {
        bail!("all = true needs a regex");
    }
    let certainty = m.certainty.unwrap_or(100);
    if certainty == 0 || certainty > 100 {
        bail!("certainty must be between 1 and 100");
    }

    Ok(Matcher {
        search,
        pattern,
        status: m.status,
        url: m.url,
        certainty,
        all: m.all,
        exclude: m
            .exclude
            .map(|e| Regex::new(&e).map_err(|e| anyhow!("bad exclude regex: {e}")))
            .transpose()?,
        version: m.version,
        string: m.string,
        module: m.module,
        os: m.os,
        account: m.account,
    })
}

/// Build the `--grep` plugin.
pub fn grep_plugin(pattern: &str) -> Result<Plugin> {
    let re = Regex::new(pattern).map_err(|e| anyhow!("bad --grep regex: {e}"))?;
    let group = if re.captures_len() > 1 { 1 } else { 0 };
    Ok(Plugin {
        name: "Grep".into(),
        label: Some("Grep".into()),
        description: "Matches for the --grep pattern".into(),
        website: None,
        category: "info".into(),
        matches: vec![Matcher {
            search: Search::Body,
            pattern: Pattern::Regex(re),
            status: None,
            url: None,
            certainty: 100,
            all: true,
            exclude: None,
            version: None,
            string: Some(Capture::Group(group)),
            module: None,
            os: None,
            account: None,
        }],
        source: "--grep".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_plugins_load() {
        let plugins = load_builtin().expect("built-in plugins must parse");
        assert!(plugins.len() > 50);
        let mut names: Vec<_> = plugins.iter().map(|p| p.name.to_ascii_lowercase()).collect();
        names.sort();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len(), "duplicate plugin names");
        for p in &plugins {
            assert!(
                CATEGORIES.iter().any(|(c, _)| *c == p.category),
                "{} has unknown category {}",
                p.name,
                p.category
            );
        }
    }

    #[test]
    fn rejects_bad_group() {
        let src = r#"
            [[plugin]]
            name = "X"
            matches = [ { regex = 'a(b)', version = 2 } ]
        "#;
        assert!(parse_file(src, "t").is_err());
    }
}
