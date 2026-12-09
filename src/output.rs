use crate::engine::{Detection, ScanResult};
use crate::plugin::{Plugin, category_label, category_rank};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Grouped, aligned, colored report (default)
    Pretty,
    /// One line per URL, WhatWeb-style
    Brief,
    /// A single JSON array
    Json,
    /// One JSON object per line
    Jsonl,
}

#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color && !s.is_empty() {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String { self.paint("1", s) }
    pub fn dim(&self, s: &str) -> String { self.paint("2", s) }
    pub fn red(&self, s: &str) -> String { self.paint("31", s) }
    pub fn green(&self, s: &str) -> String { self.paint("32", s) }
    pub fn yellow(&self, s: &str) -> String { self.paint("33", s) }
    pub fn blue(&self, s: &str) -> String { self.paint("34", s) }
    pub fn magenta(&self, s: &str) -> String { self.paint("35", s) }
    pub fn cyan(&self, s: &str) -> String { self.paint("36", s) }
    pub fn bold_white(&self, s: &str) -> String { self.paint("1;97", s) }

    fn status(&self, code: u16, s: &str) -> String {
        match code {
            200..=299 => self.paint("1;32", s),
            300..=399 => self.paint("1;36", s),
            400..=499 => self.paint("1;33", s),
            _ => self.paint("1;31", s),
        }
    }
}

/// A piece of text whose visible width is known even after coloring.
struct Span {
    width: usize,
    text: String,
}

impl Span {
    fn new(plain: &str, text: String) -> Self {
        Self { width: plain.chars().count(), text }
    }
}

/// Lays out `items` separated by `sep`, starting at column `indent` and
/// wrapping before `width`. Continuation lines are indented to `indent`.
fn wrap(items: &[Span], sep: &Span, indent: usize, width: usize) -> String {
    let mut out = String::new();
    let mut col = indent;
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            if col + sep.width + item.width > width && col > indent {
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                col = indent;
            } else {
                out.push_str(&sep.text);
                col += sep.width;
            }
        }
        out.push_str(&item.text);
        col += item.width;
    }
    out
}

fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}

fn certainty_word(c: u8) -> &'static str {
    match c {
        100 => "certain",
        75..=99 => "probable",
        _ => "possible",
    }
}

fn tech_span(d: &Detection, s: Style) -> Span {
    let mut plain = d.name.clone();
    let mut text = if d.certainty < 100 { d.name.clone() } else { s.bold_white(&d.name) };
    if !d.version.is_empty() {
        let v = d.version.join(", ");
        plain.push(' ');
        plain.push_str(&v);
        text.push(' ');
        text.push_str(&s.green(&v));
    }
    let extras: Vec<&String> = d.os.iter().chain(&d.string).chain(&d.account).chain(&d.module).collect();
    if !extras.is_empty() {
        let e = extras.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ");
        plain.push_str(&format!(" ({e})"));
        text.push_str(&format!(" {}", s.cyan(&format!("({e})"))));
    }
    if d.certainty < 100 {
        plain.push('?');
        text.push_str(&s.yellow("?"));
    }
    Span::new(&plain, text)
}

pub struct Pretty {
    pub style: Style,
    pub width: usize,
    pub verbose: u8,
}

impl Pretty {
    pub fn render(&self, r: &ScanResult) -> String {
        let s = self.style;
        let mut out = String::new();

        let Some(url) = &r.url else {
            out.push_str(&format!(
                " {} {}  {}\n\n",
                s.red("✗"),
                s.bold(&r.target),
                s.red(r.error.as_deref().unwrap_or("unknown error"))
            ));
            return out;
        };

        let status = r.status.unwrap_or(0);
        let status_txt = format!("{} {}", status, r.status_text.as_deref().unwrap_or("")).trim().to_string();
        out.push_str(&format!(" {} {}  {}\n", s.status(status, "●"), s.bold(url), s.status(status, &status_txt)));

        let mut facts = Vec::new();
        if let Some(ip) = &r.ip {
            facts.push(Span::new(ip, s.magenta(ip)));
        }
        if let Some(g) = &r.geo {
            if let Some(place) = g.place() {
                let place = match &g.country_code {
                    Some(cc) => format!("{place} ({cc})"),
                    None => place,
                };
                facts.push(Span::new(&place, s.cyan(&place)));
            }
            if let Some(net) = g.network() {
                facts.push(Span::new(&net, net.clone()));
            }
        }
        let ms = format!("{} ms", r.elapsed_ms);
        facts.push(Span::new(&ms, ms.clone()));
        if let Some(sz) = r.size {
            let sz = human_size(sz);
            facts.push(Span::new(&sz, sz.clone()));
        }
        let req = format!("{} request{}", r.requests, if r.requests == 1 { "" } else { "s" });
        facts.push(Span::new(&req, req.clone()));
        out.push_str(&format!("   {}\n", wrap(&facts, &Span::new(" · ", s.dim(" · ")), 3, self.width)));

        if !r.redirects.is_empty() {
            let mut spans = Vec::new();
            for hop in &r.redirects {
                spans.push(Span::new(&hop.url, s.dim(&hop.url)));
                let arrow = if hop.kind == "http" { format!("─{}→", hop.status) } else { "─meta→".into() };
                spans.push(Span::new(&arrow, s.cyan(&arrow)));
            }
            spans.push(Span::new(url, s.dim(url)));
            let sep = Span::new(" ", " ".into());
            out.push_str(&format!("   {} {}\n", s.cyan("↳"), wrap(&spans, &sep, 5, self.width)));
        }
        out.push('\n');

        let (info, tech): (Vec<&Detection>, Vec<&Detection>) =
            r.detections.iter().partition(|d| d.category == "info");

        let mut groups: Vec<(&str, Vec<&Detection>)> = Vec::new();
        for d in &tech {
            match groups.iter_mut().find(|(c, _)| *c == d.category) {
                Some((_, v)) => v.push(d),
                None => groups.push((&d.category, vec![d])),
            }
        }
        groups.sort_by_key(|(c, _)| category_rank(c));

        let (flags, rows): (Vec<&Detection>, Vec<&Detection>) =
            info.iter().partition(|d| d.values().next().is_none());
        let flag_label = "Page";

        let label_w = rows
            .iter()
            .map(|d| d.label.chars().count())
            .chain(groups.iter().map(|(c, _)| category_label(c).chars().count()))
            .chain((!flags.is_empty()).then_some(flag_label.len()))
            .max()
            .unwrap_or(0)
            .max(6);
        let indent = 3 + label_w + 2;
        let row = |label: &str, body: String| {
            format!("   {}{}  {body}\n", s.blue(label), " ".repeat(label_w - label.chars().count()))
        };

        for d in &rows {
            let vals: Vec<Span> = d.values().map(|v| Span::new(v, v.clone())).collect();
            out.push_str(&row(&d.label, wrap(&vals, &Span::new(", ", s.dim(", ")), indent, self.width)));
        }
        if !flags.is_empty() {
            let vals: Vec<Span> = flags.iter().map(|d| Span::new(&d.label, s.green(&d.label))).collect();
            out.push_str(&row(flag_label, wrap(&vals, &Span::new(" · ", s.dim(" · ")), indent, self.width)));
        }
        if !info.is_empty() && !groups.is_empty() {
            out.push('\n');
        }

        let name_w = tech
            .iter()
            .map(|d| tech_span(d, s).width)
            .filter(|w| *w <= 40)
            .max()
            .unwrap_or(0)
            + 2;

        for (cat, dets) in &groups {
            let label = category_label(cat);
            let pad = " ".repeat(label_w - label.chars().count());
            if self.verbose == 0 {
                let spans: Vec<Span> = dets.iter().map(|d| tech_span(d, s)).collect();
                let sep = Span::new(" · ", s.dim(" · "));
                out.push_str(&format!("   {}{pad}  {}\n", s.yellow(label), wrap(&spans, &sep, indent, self.width)));
            } else {
                out.push_str(&format!("   {}\n", s.yellow(label)));
                for d in dets {
                    let span = tech_span(d, s);
                    let detail = format!("{}  {}", s.dim(&format!("{:<8}", certainty_word(d.certainty))), d.description);
                    if span.width + 2 > name_w {
                        out.push_str(&format!("     {}\n     {}{detail}\n", span.text, " ".repeat(name_w)));
                    } else {
                        out.push_str(&format!("     {}{}{detail}\n", span.text, " ".repeat(name_w - span.width)));
                    }
                    if self.verbose >= 2 {
                        for e in &d.evidence {
                            out.push_str(&format!("       {} {}\n", s.dim("↳"), s.dim(e)));
                        }
                    }
                }
            }
        }

        if tech.is_empty() {
            out.push_str(&format!("   {}\n", s.dim("no technologies identified")));
        }
        out.push('\n');
        out
    }
}

/// WhatWeb-compatible single line per URL (one extra line per redirect hop).
pub fn brief(r: &ScanResult, s: Style) -> String {
    let mut out = String::new();
    for hop in &r.redirects {
        out.push_str(&format!(
            "{} [{}] {}[{}]\n",
            s.blue(&hop.url),
            s.status(hop.status, &format!("{} {}", hop.status, hop.reason)),
            s.bold_white(if hop.kind == "http" { "RedirectLocation" } else { "Meta-Refresh-Redirect" }),
            s.cyan(&hop.location)
        ));
    }
    let Some(url) = &r.url else {
        out.push_str(&format!(
            "{} {}\n",
            s.blue(&r.target),
            s.red(&format!("ERROR: {}", r.error.as_deref().unwrap_or("unknown")))
        ));
        return out;
    };
    let status = r.status.unwrap_or(0);
    let mut parts: Vec<(String, String)> = Vec::new();
    if let Some(ip) = &r.ip {
        parts.push(("ip".into(), format!("{}[{}]", s.bold_white("IP"), s.cyan(ip))));
    }
    if let Some(g) = &r.geo {
        if let (Some(name), Some(cc)) = (&g.country, &g.country_code) {
            parts.push((
                "country".into(),
                format!("{}[{}][{}]", s.bold_white("Country"), s.cyan(&name.to_uppercase()), s.cyan(cc)),
            ));
        }
        if let Some(net) = g.network() {
            parts.push(("asn".into(), format!("{}[{}]", s.bold_white("ASN"), s.cyan(&net))));
        }
    }
    for d in &r.detections {
        let vals: Vec<String> = d
            .version
            .iter()
            .map(|v| s.green(v))
            .chain(d.os.iter().chain(&d.string).chain(&d.account).chain(&d.module).map(|v| s.cyan(v)))
            .collect();
        let name = if d.certainty < 100 { format!("{}?", d.name) } else { d.name.clone() };
        parts.push((d.name.to_ascii_lowercase(), if vals.is_empty() {
            s.bold_white(&name)
        } else {
            format!("{}[{}]", s.bold_white(&name), vals.join(","))
        }));
    }
    parts.sort_by(|a, b| a.0.cmp(&b.0));
    out.push_str(&format!(
        "{} [{}] {}\n",
        s.blue(url),
        s.status(status, &format!("{} {}", status, r.status_text.as_deref().unwrap_or(""))),
        parts.into_iter().map(|(_, p)| p).collect::<Vec<_>>().join(", ")
    ));
    out
}

pub fn list_plugins(plugins: &[Plugin], s: Style, width: usize) -> String {
    let mut out = String::new();
    let mut sorted: Vec<&Plugin> = plugins.iter().collect();
    sorted.sort_by(|a, b| {
        category_rank(&a.category)
            .cmp(&category_rank(&b.category))
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    let name_w = sorted.iter().map(|p| p.name.chars().count()).max().unwrap_or(0);
    let mut current = "";
    for p in &sorted {
        if p.category != current {
            current = &p.category;
            let n = sorted.iter().filter(|q| q.category == current).count();
            out.push_str(&format!("\n {} {}\n", s.yellow(category_label(current)), s.dim(&format!("({n})"))));
        }
        let mark = if p.has_aggressive() { s.magenta("+") } else { " ".into() };
        let avail = width.saturating_sub(name_w + 7).max(20);
        let mut desc: String = p.description.chars().take(avail).collect();
        if p.description.chars().count() > avail {
            desc.pop();
            desc.push('…');
        }
        out.push_str(&format!(
            "  {mark} {}{}  {}\n",
            s.bold_white(&p.name),
            " ".repeat(name_w - p.name.chars().count()),
            s.dim(&desc)
        ));
    }
    out.push_str(&format!(
        "\n {} plugins · {} has extra checks at aggression 3+\n",
        plugins.len(),
        s.magenta("+")
    ));
    out
}

pub fn plugin_info(p: &Plugin, s: Style) -> String {
    let mut out = format!("\n {}  {}\n", s.bold_white(&p.name), s.yellow(category_label(&p.category)));
    if !p.description.is_empty() {
        out.push_str(&format!("   {}\n", p.description));
    }
    if let Some(w) = &p.website {
        out.push_str(&format!("   {}\n", s.blue(w)));
    }
    out.push_str(&format!("   {}\n\n   {}\n", s.dim(&format!("source: {}", p.source)), s.bold("Matchers")));
    for m in &p.matches {
        let tag = if m.is_aggressive() { s.magenta("aggressive") } else { s.green("passive   ") };
        let cert = if m.certainty == 100 { String::new() } else { s.dim(&format!("  (certainty {})", m.certainty)) };
        out.push_str(&format!("   {tag}  {}{cert}\n", m.describe()));
    }
    out.push('\n');
    out
}
