//! Command-line arguments. Flag names follow mitmdump where one exists.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Args, Parser, Subcommand};
use mitmora_mcp::McpConfig;
use mitmora_runtime::{DumpOptions, Options, RuleOptions};

/// Mitmora: an intercepting HTTP(S) proxy.
#[derive(Debug, Parser)]
#[command(name = "mitmora", version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the proxy without a user interface and print flows (like mitmdump).
    Run(Box<RunArgs>),
    /// Pack, inspect, install, uninstall, list or invoke external Mitmora plugins.
    Plugin(PluginArgs),
    /// Inspect, export, install or remove the Mitmora root CA certificate.
    Cert(CertArgs),
    /// Run an offline loopback self-test verifying CA generation and HTTP proxying.
    Selftest(SelftestArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CertArgs {
    /// Directory for Mitmora data (CA files live here).
    #[arg(long, value_name = "DIR", global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: CertAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CertAction {
    /// Show CA paths and whether the CA is trusted by the OS certificate store.
    Status,
    /// Print the directory containing the CA files.
    Path,
    /// Export the CA certificate (`pem`, `cer`, or `p12`) to a file.
    Export {
        /// Output file path.
        output: PathBuf,
        /// Format (`pem`, `cer`, or `p12`; inferred from extension when omitted).
        #[arg(long, value_name = "FMT")]
        format: Option<String>,
    },
    /// Install the CA for the current user (system-wide on Linux, requires authorization).
    Install,
    /// Remove the CA from the OS trust store (system-wide on Linux).
    Uninstall,
}

#[derive(Debug, Args)]
pub(crate) struct SelftestArgs {
    /// Optional data directory override (uses ephemeral CA when omitted).
    #[arg(long, value_name = "DIR")]
    pub(crate) data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct PluginArgs {
    /// Directory for Mitmora data (plugins live under `<data-dir>/plugins`).
    #[arg(long, value_name = "DIR", global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: PluginAction,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PluginAction {
    /// Pack a validated plugin directory into a `.mitmora-plugin` zip archive.
    Pack {
        /// Source plugin directory containing `plugin.json`.
        source: PathBuf,
        /// Output `.mitmora-plugin` archive path.
        output: PathBuf,
    },
    /// Show permissions, match filters and dependencies of a `.mitmora-plugin` archive.
    Inspect {
        /// Path to the `.mitmora-plugin` archive.
        archive: PathBuf,
    },
    /// Install a plugin from a `.mitmora-plugin` archive or local directory.
    Install {
        /// Archive file or plugin directory.
        source: PathBuf,
        /// Skip interactive permission confirmation.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Uninstall an external plugin and delete its private storage.
    Uninstall {
        /// Plugin identifier (e.g. `com.mitmora.rewrite`).
        id: String,
    },
    /// List installed external plugins.
    List,
    /// Run a `mitmora.cliCommand` extension exported by a script plugin.
    Exec {
        /// Plugin directory to load (optional; uses installed plugins when omitted).
        #[arg(long = "plugin", value_name = "DIR")]
        plugin_dirs: Vec<PathBuf>,
        /// Plugin identifier.
        plugin_id: String,
        /// Command extension id.
        command_id: String,
        /// Optional JSON payload passed to the command handler.
        #[arg(default_value = "{}")]
        args_json: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Proxy mode specification, e.g. `regular`, `socks5`, `upstream:http://host:port`,
    /// `upstream:socks5h://host:1080`, `reverse:https://host` or `regular@8081`.
    /// Repeat to run several modes side by side.
    #[arg(short = 'm', long = "mode", value_name = "MODE")]
    mode: Vec<String>,
    /// Address to listen on, as HOST:PORT (default 127.0.0.1:8080).
    #[arg(long, value_name = "HOST:PORT")]
    listen: Option<String>,
    /// Address to bind to.
    #[arg(long, value_name = "HOST")]
    listen_host: Option<String>,
    /// Port to listen on.
    #[arg(short = 'p', long, value_name = "PORT")]
    listen_port: Option<u16>,
    /// Do not intercept connections to matching `host:port` (regular expression). May be
    /// repeated.
    #[arg(long = "ignore-hosts", value_name = "HOST")]
    ignore_hosts: Vec<String>,
    /// Intercept only connections to matching `host:port` (regular expression). May be
    /// repeated.
    #[arg(long = "allow-hosts", value_name = "HOST")]
    allow_hosts: Vec<String>,
    /// Do not verify upstream server certificates.
    #[arg(short = 'k', long)]
    ssl_insecure: bool,
    /// Send matching requests to another URL: `[/flow-filter]/url-regex/replacement`, where
    /// `/` can be any character. May be repeated.
    #[arg(short = 'M', long = "map-remote", value_name = "PATTERN")]
    map_remote: Vec<String>,
    /// Answer matching requests from a local file or directory:
    /// `[/flow-filter]/url-regex/path`. May be repeated.
    #[arg(long = "map-local", value_name = "PATTERN")]
    map_local: Vec<String>,
    /// Replace parts of bodies: `[/flow-filter]/regex/[@]replacement`. May be repeated.
    #[arg(short = 'B', long = "modify-body", value_name = "PATTERN")]
    modify_body: Vec<String>,
    /// Set or remove headers: `[/flow-filter]/name/[@]value` (an empty value removes the
    /// header). May be repeated.
    #[arg(short = 'H', long = "modify-headers", value_name = "PATTERN")]
    modify_headers: Vec<String>,
    /// Remove request headers that let servers answer 304 Not Modified.
    #[arg(long)]
    anticache: bool,
    /// Ask servers for uncompressed responses.
    #[arg(long)]
    anticomp: bool,
    /// Add the cookies servers set to the requests this filter matches.
    #[arg(long, value_name = "FILTER")]
    stickycookie: Option<String>,
    /// Directory for the CA and other data (default: %APPDATA%\Mitmora on Windows,
    /// ~/.mitmora elsewhere).
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// Read a mitmproxy flow file offline. With --mcp, keep the imported session available.
    #[arg(short = 'r', long = "read-file", value_name = "FILE")]
    read_file: Option<PathBuf>,
    /// Save completed flows to a new mitmproxy flow file as they finish.
    #[arg(short = 'w', long = "write-file", value_name = "FILE")]
    write_file: Option<PathBuf>,
    /// Set an option, e.g. `--set body_size_limit=10m`. May be repeated; list options such as
    /// `ignore_hosts` collect every value.
    #[arg(short = 's', long = "set", value_name = "OPTION=VALUE")]
    set: Vec<String>,
    /// Output detail: 0 silent, 1 summary, 2 with headers, 3 with bodies.
    #[arg(long, value_name = "LEVEL", value_parser = clap::value_parser!(u8).range(0..=3))]
    flow_detail: Option<u8>,
    /// Do not print flows (same as `--flow-detail 0`).
    #[arg(short = 'q', long)]
    quiet: bool,
    /// Use the Host header for URLs in the output.
    #[arg(long)]
    showhost: bool,
    /// Enable the embedded MCP Streamable HTTP server on 127.0.0.1.
    #[arg(long)]
    mcp: bool,
    /// Print the MCP client configuration once, including the bearer token when enabled.
    #[arg(long, requires = "mcp")]
    mcp_show_config: bool,
    /// Port for the MCP server (default 8000; always binds to 127.0.0.1).
    #[arg(long, default_value_t = 8000, value_name = "PORT")]
    mcp_port: u16,
    /// Run the MCP server in read-only mode (expose only query tools).
    #[arg(long)]
    mcp_read_only: bool,
    /// Fixed bearer access token for the MCP server (generated randomly by default).
    #[arg(long, value_name = "TOKEN")]
    mcp_token: Option<String>,
    /// Load an external plugin directory in development mode with live hot reload.
    /// May be repeated.
    #[arg(long = "plugin", value_name = "DIR")]
    plugin: Vec<PathBuf>,
    /// Disable bearer token authentication for the MCP server (unsafe; local trusted use only).
    #[arg(long)]
    mcp_no_token: bool,
    /// Optional console display filter expression (e.g. `"~m POST"`).
    #[arg(value_name = "FILTER")]
    filter: Option<String>,
}

/// Everything `run` needs, resolved from the arguments.
#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) options: Options,
    pub(crate) rules: RuleOptions,
    pub(crate) dump: DumpOptions,
    /// The `--data-dir` override.
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) read_file: Option<PathBuf>,
    pub(crate) write_file: Option<PathBuf>,
    /// Development plugin directories passed via `--plugin <dir>`.
    pub(crate) dev_plugins: Vec<PathBuf>,
    /// MCP server configuration when `--mcp` is set.
    pub(crate) mcp: Option<McpConfig>,
    pub(crate) mcp_show_config: bool,
}

impl RunArgs {
    /// Applies `--set` first, then the dedicated flags, which win.
    pub(crate) fn into_settings(self) -> anyhow::Result<Settings> {
        let mut options = Options::default();
        let mut rules = RuleOptions::default();
        let mut dump = DumpOptions {
            color: crate::output::use_color_stdout(),
            ..DumpOptions::default()
        };
        for (name, values) in group_assignments(&self.set)? {
            match (name, &values[..]) {
                ("flow_detail", [value]) => {
                    let level: u8 = value.parse().context("invalid flow_detail")?;
                    if level > 3 {
                        bail!("invalid flow_detail `{level}`: must be between 0 and 3");
                    }
                    dump.flow_detail = level;
                }
                ("showhost", [value]) => {
                    dump.showhost = value.parse().context("invalid showhost")?;
                }
                ("dumper_filter", [value]) => {
                    let expr = value.trim();
                    dump.filter = if expr.is_empty() {
                        None
                    } else {
                        Some(
                            mitmora_runtime::Filter::parse(expr)
                                .context("invalid dumper_filter")?,
                        )
                    };
                }
                _ if RuleOptions::NAMES.contains(&name) => rules.set(name, &values)?,
                _ => options.set(name, &values)?,
            }
        }
        if let Some(expr) = self
            .filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            dump.filter =
                Some(mitmora_runtime::Filter::parse(expr).context("invalid filter expression")?);
        }
        if !self.mode.is_empty() {
            options.mode = self.mode;
        }
        let explicit_host = self.listen.is_some() || self.listen_host.is_some();
        if let Some(listen) = &self.listen {
            let (host, port) = parse_listen(listen)?;
            (options.listen_host, options.listen_port) = (host, Some(port));
        }
        if let Some(host) = self.listen_host {
            options.listen_host = host;
        }
        if let Some(port) = self.listen_port {
            options.listen_port = Some(port);
        }
        if explicit_host {
            let listen_host = format_host_for_spec(&options.listen_host);
            for mode in &mut options.mode {
                let base = mode.split('@').next().unwrap_or(mode);
                if (base == "wireguard" || base.starts_with("wireguard:")) && !mode.contains('@') {
                    if let Some(port) = options.listen_port {
                        *mode = format!("{mode}@{listen_host}:{port}");
                    } else {
                        *mode = format!("{mode}@{listen_host}:51820");
                    }
                }
            }
        }
        if let Some(level) = self.flow_detail {
            dump.flow_detail = level;
        }
        if self.quiet {
            dump.flow_detail = 0;
        }
        dump.showhost |= self.showhost;
        options.ignore_hosts.extend(self.ignore_hosts);
        options.allow_hosts.extend(self.allow_hosts);
        options.ssl_insecure |= self.ssl_insecure;
        rules.map_remote.extend(self.map_remote);
        rules.map_local.extend(self.map_local);
        rules.modify_body.extend(self.modify_body);
        rules.modify_headers.extend(self.modify_headers);
        rules.anticache |= self.anticache;
        rules.anticomp |= self.anticomp;
        if self.stickycookie.is_some() {
            rules.stickycookie = self.stickycookie;
        }
        let mcp = self.mcp.then(|| McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.mcp_port),
            read_only: self.mcp_read_only,
            require_token: !self.mcp_no_token,
            token: self.mcp_token,
        });
        Ok(Settings {
            options,
            rules,
            dump,
            data_dir: self.data_dir,
            read_file: self.read_file,
            write_file: self.write_file,
            dev_plugins: self.plugin,
            mcp,
            mcp_show_config: self.mcp_show_config,
        })
    }
}

/// Groups `--set name=value` by name, in order of first appearance, like mitmproxy's
/// `OptManager.set`.
fn group_assignments(assignments: &[String]) -> anyhow::Result<Vec<(&str, Vec<&str>)>> {
    let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
    for assignment in assignments {
        let (name, value) = assignment
            .split_once('=')
            .with_context(|| format!("--set expects OPTION=VALUE, got {assignment:?}"))?;
        match groups.iter_mut().find(|(group, _)| *group == name) {
            Some((_, values)) => values.push(value),
            None => groups.push((name, vec![value])),
        }
    }
    Ok(groups)
}

/// Parses `HOST:PORT`, `[IPV6]:PORT` or `:PORT` (all interfaces).
fn parse_listen(listen: &str) -> anyhow::Result<(String, u16)> {
    let Some((host, port)) = listen.rsplit_once(':') else {
        bail!("--listen expects HOST:PORT, got {listen:?}");
    };
    let port = port
        .parse()
        .with_context(|| format!("invalid port in --listen {listen:?}"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let host = if host.is_empty() { "0.0.0.0" } else { host };
    Ok((host.to_owned(), port))
}

fn format_host_for_spec(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(args: &[&str]) -> anyhow::Result<Settings> {
        let mut argv = vec!["mitmora", "run"];
        argv.extend_from_slice(args);
        let Command::Run(run) = Cli::try_parse_from(argv)?.command else {
            bail!("expected run subcommand");
        };
        (*run).into_settings()
    }

    #[test]
    fn defaults_listen_on_loopback_8080() {
        let settings = settings(&[]).unwrap();
        let options = &settings.options;
        let spec = &options.modes().unwrap()[0];
        assert_eq!(
            options.listen_address(spec),
            Some(("127.0.0.1".to_owned(), 8080))
        );
        assert_eq!(settings.dump.flow_detail, 1);
    }

    #[test]
    fn flags_override_set_options() {
        let settings = settings(&[
            "--set",
            "listen_port=1",
            "-p",
            "2",
            "--set",
            "flow_detail=3",
            "-q",
        ])
        .unwrap();
        assert_eq!(settings.options.listen_port, Some(2));
        assert_eq!(settings.dump.flow_detail, 0);
    }

    #[test]
    fn listen_accepts_ipv6_and_empty_host() {
        assert_eq!(
            parse_listen("[::1]:9000").unwrap(),
            ("::1".to_owned(), 9000)
        );
        assert_eq!(parse_listen(":9000").unwrap(), ("0.0.0.0".to_owned(), 9000));
        assert!(parse_listen("9000").is_err());
    }

    #[test]
    fn repeated_list_options_collect_values() {
        let settings = settings(&[
            "--set",
            "ignore_hosts=a",
            "--set",
            "ignore_hosts=b",
            "--ignore-hosts",
            "c",
            "-k",
        ])
        .unwrap();
        assert_eq!(settings.options.ignore_hosts, ["a", "b", "c"]);
        assert!(settings.options.ssl_insecure);
    }

    #[test]
    fn rule_options_come_from_set_and_flags() {
        let settings = settings(&[
            "--set",
            "block_list=/~d ads/404",
            "--set",
            "map_remote=/a/b",
            "-M",
            "/c/d",
            "-H",
            "/X-A/1",
            "--anticomp",
            "--stickycookie",
            "~d mitmora.com",
        ])
        .unwrap();
        let rules = &settings.rules;
        assert_eq!(rules.block_list, ["/~d ads/404"]);
        assert_eq!(rules.map_remote, ["/a/b", "/c/d"]);
        assert_eq!(rules.modify_headers, ["/X-A/1"]);
        assert!(rules.anticomp && !rules.anticache);
        assert_eq!(rules.stickycookie.as_deref(), Some("~d mitmora.com"));
    }

    #[test]
    fn repeated_scalar_options_are_an_error() {
        assert!(settings(&["--set", "listen_port=1", "--set", "listen_port=2"]).is_err());
    }

    #[test]
    fn unknown_set_option_is_an_error() {
        assert!(settings(&["--set", "nope=1"]).is_err());
        assert!(settings(&["--set", "novalue"]).is_err());
    }

    #[test]
    fn mcp_flags_configure_loopback_server() {
        let off = settings(&[]).unwrap();
        assert!(off.mcp.is_none());

        let on = settings(&["--mcp", "--mcp-port", "8123", "--mcp-read-only"]).unwrap();
        let mcp = on.mcp.unwrap();
        assert_eq!(mcp.listen_addr, SocketAddr::from(([127, 0, 0, 1], 8123)));
        assert!(mcp.read_only);
        assert!(mcp.require_token);
    }
}
