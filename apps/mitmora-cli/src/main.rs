//! The `mitmora` command-line binary (layer L6).
//!
//! Headless proxy similar to mitmdump, plus `mitmora plugin` subcommands for packing,
//! inspecting, installing, uninstalling and executing external plugins (FR-PLUG-010/015).
#![forbid(unsafe_code)]

mod args;
mod output;

use std::fs::File;
use std::io::{BufReader, Seek as _, Write as _};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use clap::Parser as _;
use mitmora_mcp::McpPlugin;
use mitmora_runtime::{
    CaSource, ConsoleConfig, ConsoleDump, DataPaths, FlowFileFormat, FlowRecording, FlowService,
    InstallTrust, ModeService, OFFICIAL_PLUGIN_REPOSITORY, PluginId, PluginService, Runtime,
    RuntimeConfig, SystemService, default_cert_trust, inspect_archive, install_from_archive,
    install_from_dir, pack_plugin, read_mitm_flow, run_selftest, uninstall_plugin,
};

use crate::args::{
    CertAction, CertArgs, Cli, Command, PluginAction, PluginArgs, RunArgs, SelftestArgs,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    init_logging();
    match cli.command {
        Command::Run(args) => run(*args).await,
        Command::Plugin(args) => handle_plugin(args).await,
        Command::Cert(args) => handle_cert(args),
        Command::Selftest(args) => handle_selftest(args).await,
    }
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    let settings = args.into_settings()?;
    let mut input = settings
        .read_file
        .as_ref()
        .map(|path| {
            File::open(path)
                .map(BufReader::new)
                .with_context(|| format!("cannot open capture {}", path.display()))
        })
        .transpose()?;
    let recording = settings
        .write_file
        .as_ref()
        .map(|path| {
            FlowRecording::create(path)
                .map(Arc::new)
                .with_context(|| format!("cannot create capture {}", path.display()))
        })
        .transpose()?;
    if let Some(input) = &mut input {
        let console = ConsoleDump::new(settings.dump.clone(), output::flow_output());
        while let Some(flow) = read_mitm_flow(input).context("cannot read capture")? {
            console.echo_saved(&flow);
            if let Some(recording) = &recording {
                recording.add(&flow).context("cannot write capture")?;
            }
        }
        if settings.mcp.is_none() {
            return finish_recording(recording.as_deref());
        }
        input.rewind().context("cannot rewind capture")?;
    }
    let console = (settings.dump.flow_detail > 0).then(|| ConsoleConfig {
        options: settings.dump,
        output: output::flow_output(),
    });
    let paths = resolve_paths(settings.data_dir)?;
    let config = RuntimeConfig {
        options: settings.options,
        rules: settings.rules,
        plugins: vec![Arc::new(McpPlugin)],
        dev_plugin_dirs: settings.dev_plugins,
        console,
        recording: recording.clone(),
        ..RuntimeConfig::for_profile(&paths)
    };
    let runtime = Arc::new(Runtime::build(config)?);
    let _bus_bridge = runtime.spawn_plugin_event_bridge();
    let _dev_watcher = runtime.spawn_dev_plugin_watcher(Duration::from_millis(300));
    if let Some(mut input) = input {
        runtime.read_flow_file(FlowFileFormat::Mitm, &mut input)?;
    } else {
        for spec in &runtime.options().mode {
            match runtime.start_mode(spec).await {
                Ok(status) => {
                    if let Some(config) = runtime.wireguard_client_config(&status.spec) {
                        writeln!(
                            std::io::stdout(),
                            "WireGuard client configuration ({}):\n{config}",
                            status.spec
                        )
                        .context("cannot print WireGuard client configuration")?;
                    }
                }
                Err(err) => {
                    runtime.stop_all_modes().await;
                    return Err(err.into());
                }
            }
        }
    }
    let mcp = match settings.mcp {
        Some(mcp_cfg) => {
            let server = match mitmora_mcp::start_server(Arc::clone(&runtime), mcp_cfg).await {
                Ok(server) => server,
                Err(err) => {
                    runtime.stop_all_modes().await;
                    return Err(err.into());
                }
            };
            tracing::info!(
                endpoint = %server.endpoint_url(),
                read_only = server.is_read_only(),
                "MCP server ready"
            );
            if settings.mcp_show_config {
                writeln!(std::io::stdout(), "{}", server.client_config_json())
                    .context("cannot print MCP client configuration")?;
            }
            Some(server)
        }
        None => None,
    };
    let quit = tokio::signal::ctrl_c()
        .await
        .context("cannot listen for Ctrl+C");
    tracing::info!("shutting down");
    if let Some(mcp) = mcp {
        mcp.shutdown().await;
    }
    runtime.stop_all_modes().await;
    finish_recording(recording.as_deref())?;
    quit
}

fn finish_recording(recording: Option<&FlowRecording>) -> anyhow::Result<()> {
    if let Some(recording) = recording {
        recording.finish().context("cannot finish capture")?;
    }
    Ok(())
}

async fn handle_plugin(args: PluginArgs) -> anyhow::Result<()> {
    let mut out = std::io::stdout();
    match args.action {
        PluginAction::Pack { source, output } => {
            let desc = pack_plugin(&source, &output)?;
            writeln!(
                out,
                "Packed {} v{} -> {}",
                desc.id(),
                desc.version(),
                output.display()
            )?;
        }
        PluginAction::Inspect { archive } => {
            let preview = inspect_archive(&archive)?;
            writeln!(
                out,
                "{} v{} ({:?})",
                preview.descriptor.id(),
                preview.descriptor.version(),
                preview.descriptor.kind()
            )?;
            writeln!(out, "Name: {}", preview.descriptor.name())?;
            writeln!(
                out,
                "Files: {} ({} bytes)",
                preview.file_count, preview.total_bytes
            )?;
            writeln!(
                out,
                "Permissions: flows={:?}, storage={}, clipboard={}, notifications={}, fetch={:?}",
                preview.permissions.flows,
                preview.permissions.storage,
                preview.permissions.clipboard,
                preview.permissions.notifications,
                preview
                    .permissions
                    .fetch
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            )?;
            if !preview.match_filters.is_empty() {
                writeln!(out, "Match filters: {}", preview.match_filters.join(", "))?;
            }
        }
        PluginAction::Install { source, yes } => {
            let paths = resolve_paths(args.data_dir)?;
            let descriptor = if source.is_dir() {
                let raw = std::fs::read_to_string(source.join("plugin.json"))
                    .context("cannot read plugin.json from directory")?;
                mitmora_runtime::PluginDescriptor::parse(
                    &raw,
                    mitmora_runtime::PluginOrigin::External,
                )
                .map_err(|e| anyhow::anyhow!("invalid plugin.json: {e}"))?
            } else {
                inspect_archive(&source)?.descriptor
            };
            let perms = descriptor.permissions();
            writeln!(
                out,
                "Plugin: {} v{} ({:?})",
                descriptor.id(),
                descriptor.version(),
                descriptor.kind()
            )?;
            writeln!(
                out,
                "Permissions: flows={:?}, storage={}, clipboard={}, notifications={}, fetch={:?}",
                perms.flows,
                perms.storage,
                perms.clipboard,
                perms.notifications,
                perms
                    .fetch
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            )?;
            if !yes {
                write!(
                    out,
                    "Install this plugin with the permissions above? [y/N] "
                )?;
                out.flush()?;
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer)?;
                let accepted = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
                if !accepted {
                    anyhow::bail!("plugin installation cancelled by user");
                }
            }
            let installed = if source.is_dir() {
                install_from_dir(&source, &paths.plugins_dir)?
            } else {
                let trust = if descriptor.id().is_official() {
                    Runtime::verify_official_plugin_archive(&source, OFFICIAL_PLUGIN_REPOSITORY)
                        .map_err(|error| anyhow::anyhow!(error.message))?;
                    InstallTrust::VerifiedOfficial
                } else {
                    InstallTrust::ThirdParty
                };
                install_from_archive(&source, &paths.plugins_dir, trust)?
            };
            writeln!(
                out,
                "Installed {} v{} -> {}",
                installed.descriptor.id(),
                installed.descriptor.version(),
                installed.install_dir.display()
            )?;
        }
        PluginAction::Uninstall { id } => {
            let plugin_id: PluginId = id
                .parse()
                .map_err(|e: String| anyhow::anyhow!("invalid plugin id: {e}"))?;
            let paths = resolve_paths(args.data_dir)?;
            let removed =
                uninstall_plugin(&plugin_id, &paths.plugins_dir, Some(&paths.plugin_data_dir))?;
            if removed {
                writeln!(out, "Uninstalled {plugin_id}")?;
            } else {
                writeln!(out, "Plugin {plugin_id} is not installed")?;
            }
        }
        PluginAction::List => {
            let paths = resolve_paths(args.data_dir)?;
            let runtime = Runtime::build(RuntimeConfig::for_plugins(&paths))?;
            let plugins = runtime.plugins();
            let id_width = plugins
                .iter()
                .map(|p| p.id.as_str().len())
                .max()
                .unwrap_or(16)
                .max(16);
            let ver_width = plugins
                .iter()
                .map(|p| p.version.to_string().len())
                .max()
                .unwrap_or(7)
                .max(7);
            let kind_width = plugins
                .iter()
                .map(|p| format!("{:?}", p.kind).len())
                .max()
                .unwrap_or(6)
                .max(6);
            for p in plugins {
                writeln!(
                    out,
                    "{:<id_w$}  {:<ver_w$}  {:<kind_w$}  {:?}",
                    p.id,
                    p.version,
                    format!("{:?}", p.kind),
                    p.status,
                    id_w = id_width,
                    ver_w = ver_width,
                    kind_w = kind_width,
                )?;
            }
        }
        PluginAction::Exec {
            plugin_dirs,
            plugin_id,
            command_id,
            args_json,
        } => {
            let pid: PluginId = plugin_id
                .parse()
                .map_err(|e: String| anyhow::anyhow!("invalid plugin id: {e}"))?;
            let payload: serde_json::Value =
                serde_json::from_str(&args_json).context("invalid JSON arguments")?;
            let paths = resolve_paths(args.data_dir)?;
            let runtime = Runtime::build(RuntimeConfig {
                dev_plugin_dirs: plugin_dirs,
                ..RuntimeConfig::for_plugins(&paths)
            })?;
            let declared = runtime
                .extensions("mitmora.cliCommand")
                .map_err(|e| anyhow::anyhow!(e.message))?
                .into_iter()
                .any(|(owner, ext)| {
                    owner == pid
                        && ext.get("id").and_then(serde_json::Value::as_str)
                            == Some(command_id.as_str())
                });
            if !declared {
                anyhow::bail!("unknown cliCommand `{command_id}` on plugin `{pid}`");
            }
            let result = runtime
                .call_plugin_extension(&pid, "cliCommand", &command_id, &payload)
                .await?;
            writeln!(out, "{}", serde_json::to_string_pretty(&result)?)?;
        }
    }
    Ok(())
}

fn handle_cert(args: CertArgs) -> anyhow::Result<()> {
    let mut out = std::io::stdout();
    let paths = resolve_paths(args.data_dir)?;
    let data_dir = &paths.root;
    let runtime = || {
        Runtime::build(RuntimeConfig {
            ca: CaSource::for_profile(&paths),
            cert_trust: default_cert_trust(),
            ..RuntimeConfig::default()
        })
    };
    match args.action {
        CertAction::Status => {
            let runtime = runtime()?;
            writeln!(out, "CA directory: {}", data_dir.display())?;
            writeln!(
                out,
                "PEM:  {}",
                data_dir.join("mitmproxy-ca-cert.pem").display()
            )?;
            writeln!(
                out,
                "CER:  {}",
                data_dir.join("mitmproxy-ca-cert.cer").display()
            )?;
            writeln!(
                out,
                "P12:  {}",
                data_dir.join("mitmproxy-ca-cert.p12").display()
            )?;
            writeln!(out, "Trust status: {:?}", runtime.cert_trust_status())?;
        }
        CertAction::Path => {
            writeln!(out, "{}", data_dir.display())?;
        }
        CertAction::Export { output, format } => {
            let fmt = format
                .or_else(|| {
                    output
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(str::to_ascii_lowercase)
                })
                .unwrap_or_else(|| "pem".to_owned());
            let runtime = runtime()?;
            let bytes = match fmt.as_str() {
                "pem" | "cer" => runtime.ca_certificate_pem().into_bytes(),
                "p12" | "pfx" => runtime.ca_certificate_p12()?,
                other => {
                    anyhow::bail!("unsupported certificate format `{other}` (use pem, cer, p12)")
                }
            };
            if let Some(parent) = output.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&output, bytes)?;
            writeln!(out, "Exported CA ({fmt}) -> {}", output.display())?;
        }
        CertAction::Install => {
            let runtime = runtime()?;
            if runtime.cert_trust_is_system_wide() {
                writeln!(out, "CA trust applies to all users on this computer.")?;
            }
            runtime.install_ca_cert()?;
            writeln!(out, "Mitmora CA is trusted by the OS.")?;
        }
        CertAction::Uninstall => {
            let removed = runtime()?.uninstall_ca_cert()?;
            if removed {
                writeln!(out, "Removed Mitmora CA from the OS trust store.")?;
            } else {
                writeln!(
                    out,
                    "Mitmora CA was not installed in the trusted root store."
                )?;
            }
        }
    }
    Ok(())
}

async fn handle_selftest(args: SelftestArgs) -> anyhow::Result<()> {
    let mut out = std::io::stdout();
    let (ca, data_paths) = match args.data_dir {
        Some(dir) => (
            CaSource::Directory {
                dir: dir.clone(),
                import_from: None,
            },
            Some(DataPaths::from_root(dir)),
        ),
        None => (CaSource::Ephemeral, None),
    };
    let report = run_selftest(ca, data_paths.as_ref()).await;
    for check in &report.checks {
        let tag = if check.ok { "PASS" } else { "FAIL" };
        writeln!(out, "[{tag}] {:<18} {}", check.name, check.detail)?;
    }
    if !report.passed {
        anyhow::bail!("selftest failed");
    }
    Ok(())
}

fn resolve_paths(override_dir: Option<PathBuf>) -> anyhow::Result<DataPaths> {
    DataPaths::resolve(override_dir).context("cannot determine the data directory, pass --data-dir")
}

/// Logs go to stderr so that stdout carries only flow output. `RUST_LOG` overrides the level.
fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(output::use_color_stderr())
        .with_writer(std::io::stderr)
        .init();
}
