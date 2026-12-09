mod engine;
mod geo;
mod http;
mod output;
mod plugin;
mod targets;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, Parser, ValueEnum};
use engine::{RedirectMode, ScanOptions, ScanResult, Scanner};
use futures::StreamExt;
use output::{Format, Pretty, Style};
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ColorMode {
    Auto,
    Always,
    Never,
}

/// Identify the technologies behind websites: CMS, frameworks, servers,
/// JavaScript libraries, analytics, CDNs and more.
#[derive(Parser)]
#[command(name = "webwhorl", version, max_term_width = 100)]
struct Cli {
    /// URLs, hostnames, IPs or IP ranges (10.0.0.0/24, 10.0.0.1-50) to scan;
    /// http:// is assumed
    targets: Vec<String>,

    /// Read targets from a file, one per line ('-' for stdin)
    #[arg(short = 'i', long = "input-file", value_name = "FILE")]
    input_files: Vec<PathBuf>,

    /// 1 = stealthy (one request per target, plus redirects);
    /// 3 = aggressive (extra requests for plugins that matched);
    /// 4 = heavy (extra requests for every plugin)
    #[arg(short = 'a', long, default_value_t = 1, value_name = "LEVEL")]
    aggression: u8,

    /// Output format
    #[arg(short = 'f', long, value_enum, default_value_t = Format::Pretty)]
    format: Format,

    /// Write results to FILE instead of stdout (no color)
    #[arg(short = 'o', long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// More detail: -v adds descriptions and certainty, -vv adds the evidence
    #[arg(short = 'v', long, action = ArgAction::Count)]
    verbose: u8,

    /// Colorize output
    #[arg(long, value_enum, default_value_t = ColorMode::Auto, value_name = "WHEN")]
    color: ColorMode,

    /// Don't print targets that failed
    #[arg(short = 'q', long = "no-errors")]
    no_errors: bool,

    /// Report regex matches in the page body (capture group 1 if present)
    #[arg(short = 'g', long, value_name = "REGEX")]
    grep: Option<String>,

    /// Only use these plugins or categories (comma-separated; 'name*' matches a prefix)
    #[arg(short = 'p', long, value_delimiter = ',', value_name = "LIST")]
    plugins: Vec<String>,

    /// Skip these plugins or categories (comma-separated; 'name*' matches a prefix)
    #[arg(short = 'x', long = "exclude", value_delimiter = ',', value_name = "LIST")]
    exclude: Vec<String>,

    /// Load extra plugin TOML files from DIR
    #[arg(long = "plugin-dir", value_name = "DIR")]
    plugin_dirs: Vec<PathBuf>,

    /// List all plugins and exit
    #[arg(short = 'l', long = "list-plugins")]
    list_plugins: bool,

    /// Show the matchers of the named plugin(s) and exit
    #[arg(short = 'I', long = "plugin-info", value_delimiter = ',', value_name = "NAME")]
    plugin_info: Vec<String>,

    /// User-Agent header
    #[arg(short = 'U', long = "user-agent", value_name = "UA")]
    user_agent: Option<String>,

    /// Extra request header, e.g. -H 'Cookie: a=b' (repeatable)
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    headers: Vec<String>,

    /// Proxy URL (http://, https:// or socks5://)
    #[arg(long, value_name = "URL")]
    proxy: Option<String>,

    /// Which redirects to follow
    #[arg(long = "follow-redirect", value_enum, default_value_t = RedirectMode::Always, value_name = "MODE")]
    follow_redirect: RedirectMode,

    /// Maximum redirects to follow per target
    #[arg(long = "max-redirects", default_value_t = 10, value_name = "N")]
    max_redirects: usize,

    /// Number of targets to scan at once
    #[arg(short = 't', long = "threads", default_value_t = 25, value_name = "N")]
    threads: usize,

    /// Per-request timeout in seconds
    #[arg(long, default_value_t = 15, value_name = "SECS")]
    timeout: u64,

    /// GeoIP location database (.mmdb, city or country). Found automatically
    /// in /usr/share/GeoIP and similar places when not given
    #[arg(long = "geoip-db", value_name = "FILE")]
    geoip_db: Option<PathBuf>,

    /// ASN database (.mmdb). Found automatically when not given
    #[arg(long = "asn-db", value_name = "FILE")]
    asn_db: Option<PathBuf>,

    /// Don't look up the location and network of IP addresses
    #[arg(long = "no-geoip")]
    no_geoip: bool,

    /// Read at most this many KiB of each response body
    #[arg(long = "max-body", default_value_t = 4096, value_name = "KIB")]
    max_body: usize,
}

fn read_targets(cli: &Cli) -> Result<Vec<String>> {
    let mut raw = cli.targets.clone();
    for path in &cli.input_files {
        let lines: Vec<String> = if path.as_os_str() == "-" {
            std::io::stdin().lock().lines().collect::<Result<_, _>>()?
        } else {
            std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?
                .lines()
                .map(str::to_string)
                .collect()
        };
        raw.extend(
            lines
                .into_iter()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#')),
        );
    }
    let mut targets = Vec::with_capacity(raw.len());
    for t in raw {
        match targets::expand(&t)? {
            Some(hosts) => targets.extend(hosts),
            None => targets.push(t),
        }
    }
    Ok(targets)
}

/// A selector is a plugin name, a category, or a name prefix ending in `*`
/// (`optimizely*`); all case-insensitive.
fn selects(selector: &str, p: &plugin::Plugin) -> bool {
    match selector.strip_suffix('*') {
        Some(prefix) => p.name.to_ascii_lowercase().starts_with(&prefix.to_ascii_lowercase()),
        None => selector.eq_ignore_ascii_case(&p.name) || selector.eq_ignore_ascii_case(&p.category),
    }
}

fn select_plugins(cli: &Cli) -> Result<Vec<plugin::Plugin>> {
    let mut all = plugin::load_builtin()?;
    for dir in &cli.plugin_dirs {
        for p in plugin::load_dir(dir)? {
            // A user plugin with a built-in's name replaces it.
            all.retain(|q| !q.name.eq_ignore_ascii_case(&p.name));
            all.push(p);
        }
    }
    let wanted = |list: &[String], p: &plugin::Plugin| list.iter().any(|w| selects(w, p));
    for w in cli.plugins.iter().chain(&cli.exclude) {
        if !all.iter().any(|p| selects(w, p)) {
            bail!("no plugin or category matches '{w}' (see --list-plugins)");
        }
    }
    if !cli.plugins.is_empty() {
        all.retain(|p| wanted(&cli.plugins, p));
    }
    all.retain(|p| !wanted(&cli.exclude, p));
    if let Some(g) = &cli.grep {
        all.push(plugin::grep_plugin(g)?);
    }
    Ok(all)
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>> {
    raw.iter()
        .map(|h| {
            let (k, v) = h
                .split_once(':')
                .with_context(|| format!("header '{h}' must look like 'Name: value'"))?;
            Ok((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

fn term_width() -> usize {
    terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .or_else(|| std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()))
        .unwrap_or(100)
        .clamp(40, 160)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("webwhorl: {e:#}");
        std::process::exit(2);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    let to_file = cli.output.is_some();
    let color = match cli.color {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => {
            !to_file && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        }
    };
    let style = Style { color };
    let err_style = Style {
        color: match cli.color {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        },
    };
    let width = term_width();

    let plugins = select_plugins(&cli)?;
    let geo = if cli.no_geoip {
        geo::Geo::disabled()
    } else {
        geo::Geo::load(cli.geoip_db.as_deref(), cli.asn_db.as_deref())?
    };

    if cli.list_plugins {
        print!("{}", output::list_plugins(&plugins, style, width));
        return Ok(());
    }
    if !cli.plugin_info.is_empty() {
        for name in &cli.plugin_info {
            let p = plugins
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(name))
                .with_context(|| format!("no plugin named '{name}'"))?;
            print!("{}", output::plugin_info(p, style));
        }
        return Ok(());
    }

    if ![1, 3, 4].contains(&cli.aggression) {
        bail!("aggression must be 1, 3 or 4");
    }
    let targets = read_targets(&cli)?;
    if targets.is_empty() {
        bail!("no targets given (try: webwhorl example.com, or --help)");
    }
    if cli.verbose > 0 {
        let sources = geo.sources();
        if sources.is_empty() && !cli.no_geoip {
            eprintln!("{}", err_style.dim(" GeoIP: no database found (see --geoip-db)"));
        }
        for p in sources {
            eprintln!("{}", err_style.dim(&format!(" GeoIP: {}", p.display())));
        }
    }

    let fetcher = http::Fetcher::new(&http::FetchOptions {
        user_agent: cli
            .user_agent
            .clone()
            .unwrap_or_else(|| format!("webwhorl/{}", env!("CARGO_PKG_VERSION"))),
        headers: parse_headers(&cli.headers)?,
        timeout: Duration::from_secs(cli.timeout.max(1)),
        proxy: cli.proxy.clone(),
        max_body: cli.max_body.max(1) * 1024,
    })?;
    let scanner = Scanner::new(
        fetcher,
        plugins,
        ScanOptions {
            aggression: cli.aggression,
            redirect: cli.follow_redirect,
            max_redirects: cli.max_redirects,
            extras: (cli.plugins.is_empty() || cli.plugins.iter().any(|p| p.eq_ignore_ascii_case("info")))
                && !cli.exclude.iter().any(|p| p.eq_ignore_ascii_case("info")),
        },
    );

    let mut sink: Box<dyn Write> = match &cli.output {
        Some(p) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(p).with_context(|| format!("creating {}", p.display()))?,
        )),
        None => Box::new(std::io::stdout().lock()),
    };

    let pretty = Pretty { style, width, verbose: cli.verbose };
    let started = Instant::now();
    let total = targets.len();
    let (mut ok, mut failed, mut techs) = (0usize, 0usize, 0usize);
    let mut collected: Vec<ScanResult> = Vec::new();

    let mut results = futures::stream::iter(targets)
        .map(|t| {
            let scanner = &scanner;
            async move { scanner.scan(&t).await }
        })
        .buffer_unordered(cli.threads.max(1));

    while let Some(mut r) = results.next().await {
        r.geo = r.ip.as_deref().and_then(|ip| ip.parse().ok()).and_then(|ip| geo.lookup(ip));
        if r.error.is_some() {
            failed += 1;
            if cli.no_errors {
                continue;
            }
        } else {
            ok += 1;
            techs += r.detections.iter().filter(|d| d.category != "info").count();
        }
        let text = match cli.format {
            Format::Pretty => pretty.render(&r),
            Format::Brief => output::brief(&r, style),
            Format::Jsonl => format!("{}\n", serde_json::to_string(&r)?),
            Format::Json => {
                collected.push(r);
                continue;
            }
        };
        sink.write_all(text.as_bytes())?;
        sink.flush()?;
    }
    if cli.format == Format::Json {
        writeln!(sink, "{}", serde_json::to_string_pretty(&collected)?)?;
    }
    sink.flush()?;

    if cli.format == Format::Pretty && (total > 1 || to_file) {
        let s = err_style;
        let mut summary = format!(
            " {} target{} in {:.1}s  {} {} ok",
            total,
            if total == 1 { "" } else { "s" },
            started.elapsed().as_secs_f64(),
            s.dim("·"),
            s.green(&ok.to_string()),
        );
        if failed > 0 {
            summary.push_str(&format!("  {} {} failed", s.dim("·"), s.red(&failed.to_string())));
        }
        summary.push_str(&format!("  {} {} technologies", s.dim("·"), techs));
        eprintln!("{summary}");
    }
    Ok(())
}
