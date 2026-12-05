use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::{ArgAction, Args, Parser, Subcommand};
use pclient_core::protocols::tls::ClientTls;
use pclient_core::{Chain, ChainDialer, Config, DialReport, Target};
use serde::Serialize;
use serde_json::json;
use tracing_subscriber::EnvFilter;

const PREVIEW_WARNING: &str =
    "this CLI does not provide device-wide routing, DNS protection or a kill switch";

#[derive(Debug, Parser)]
#[command(
    name = "pclient",
    version,
    about = "Test proxy chains and control the local PClient service",
    disable_help_subcommand = true
)]
struct Cli {
    /// Path to the configuration file.
    #[arg(short, long, global = true, default_value = "pclient.toml")]
    config: PathBuf,

    /// Increase log verbosity. Repeat for more detail.
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,

    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Dial a target through a chain and report per-step timings.
    Test(TestArgs),

    /// Validate the configuration and print the resolved chain.
    Validate(ValidateArgs),

    /// Query the installed service or an explicitly selected preview.
    #[cfg(any(target_os = "linux", windows))]
    DaemonStatus(DaemonArgs),

    /// Connect through the service and arm its traffic block.
    #[cfg(any(target_os = "linux", windows))]
    DaemonConnect(DaemonConnectArgs),

    /// Stop the tunnel and keep the traffic block armed.
    #[cfg(any(target_os = "linux", windows))]
    DaemonDisconnect(DaemonArgs),

    /// Explicitly stop the tunnel and restore direct networking.
    #[cfg(any(target_os = "linux", windows))]
    DaemonDisableProtection(DaemonArgs),
}

#[derive(Debug, Args)]
struct TestArgs {
    /// Destination in host:port form.
    target: String,

    /// Chain ID. Defaults to default_chain in the configuration.
    #[arg(long)]
    chain: Option<String>,

    /// Perform a TLS handshake with the target after the tunnel is established.
    #[arg(long)]
    tls: bool,

    /// TLS server name for --tls. Defaults to the target host.
    #[arg(long, requires = "tls")]
    sni: Option<String>,

    /// Additional PEM CA file for --tls.
    #[arg(long, requires = "tls")]
    ca_file: Option<PathBuf>,

    /// Overall chain and optional target TLS timeout in milliseconds.
    #[arg(long, default_value_t = 60_000)]
    timeout_ms: u64,
}

#[derive(Debug, Args)]
struct ValidateArgs {
    /// Chain ID. Defaults to default_chain in the configuration.
    #[arg(long)]
    chain: Option<String>,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Debug, Args)]
struct DaemonArgs {
    /// Override the service socket (uses preview credentials unless --service is set).
    #[cfg(target_os = "linux")]
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Override the service pipe (uses preview credentials unless --service is set).
    #[cfg(windows)]
    #[arg(long)]
    pipe: Option<String>,
    /// Authenticate the privileged service at a custom endpoint.
    #[arg(long)]
    service: bool,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Debug, Args)]
struct DaemonConnectArgs {
    #[command(flatten)]
    endpoint: DaemonArgs,
    /// Chain ID. Defaults to the configuration's default chain.
    #[arg(long)]
    chain: Option<String>,
    /// Select an administrator-predefined chain instead of a desktop profile.
    #[arg(long)]
    system_profile: bool,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Validate(args) => validate(&cli.config, args.chain.as_deref(), cli.json),
        Command::Test(args) => test(&cli.config, args, cli.json).await,
        #[cfg(any(target_os = "linux", windows))]
        Command::DaemonStatus(args) => {
            daemon_call(args, pclient_ipc::Request::GetStatus, cli.json).await
        }
        #[cfg(any(target_os = "linux", windows))]
        Command::DaemonConnect(args) => daemon_connect(&cli.config, args, cli.json).await,
        #[cfg(any(target_os = "linux", windows))]
        Command::DaemonDisconnect(args) => {
            daemon_call(args, pclient_ipc::Request::Disconnect, cli.json).await
        }
        #[cfg(any(target_os = "linux", windows))]
        Command::DaemonDisableProtection(args) => {
            daemon_call(args, pclient_ipc::Request::DisableProtection, cli.json).await
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
async fn daemon_connect(
    config_path: &std::path::Path,
    args: DaemonConnectArgs,
    json: bool,
) -> anyhow::Result<()> {
    use pclient_ipc::{ProxyCredential, Request, SessionProfile};

    let request = if args.system_profile {
        Request::Connect {
            chain_id: args.chain,
        }
    } else {
        let config = Config::load(config_path)?;
        let chain = config.chain(args.chain.as_deref())?;
        let mut credentials = Vec::with_capacity(chain.hops.len());
        for hop in &chain.hops {
            let item = match &hop.auth {
                Some(reference) => reference.resolve()?,
                None => None,
            };
            credentials.push(item.map(|secret| ProxyCredential {
                username: secret.username().into(),
                password: secret.password().into(),
            }));
        }
        Request::ConnectProfile {
            profile: SessionProfile {
                config: toml::to_string(&config)?,
                chain_id: args.chain,
                credentials,
            },
        }
    };
    daemon_call(args.endpoint, request, json).await
}

#[cfg(any(target_os = "linux", windows))]
async fn daemon_call(
    args: DaemonArgs,
    request: pclient_ipc::Request,
    json_output: bool,
) -> anyhow::Result<()> {
    use pclient_ipc::{Client, Response};

    #[cfg(target_os = "linux")]
    let client = match args.socket {
        Some(path) => Client::unix(path, args.service),
        None => Client::service(),
    };
    #[cfg(windows)]
    let client = match args.pipe {
        Some(pipe) => Client::named_pipe(pipe, args.service),
        None => Client::service(),
    };
    match client
        .request(request)
        .await
        .context("contacting the local daemon")?
    {
        Response::Accepted => {
            if json_output {
                println!(r#"{{"accepted":true}}"#);
            } else {
                println!("Request accepted. Use daemon-status to check the current state.");
            }
            Ok(())
        }
        Response::Status(status) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("protection state: {:?}", status.state);
                if let Some(detail) = status.detail {
                    println!("{detail}");
                }
            }
            Ok(())
        }
        Response::Error { message, .. } => bail!("daemon error: {message}"),
        _ => bail!("daemon returned an unexpected response"),
    }
}

fn validate(
    config_path: &PathBuf,
    chain_id: Option<&str>,
    json_output: bool,
) -> anyhow::Result<()> {
    let config =
        Config::load(config_path).with_context(|| format!("loading {}", config_path.display()))?;
    let mut warnings = config.warnings();
    warnings.push(PREVIEW_WARNING.to_owned());
    let chain = config.chain(chain_id)?;

    for warning in &warnings {
        eprintln!("warning: {warning}");
    }

    if json_output {
        let hops: Vec<_> = chain
            .hops
            .iter()
            .enumerate()
            .map(|(index, hop)| {
                json!({
                    "hop": index + 1,
                    "protocol": hop.protocol.as_str(),
                    "endpoint": hop.endpoint(),
                    "timeout_ms": hop.timeout.as_millis(),
                    "tls": hop.is_encrypted(),
                    "auth": hop.auth.is_some(),
                })
            })
            .collect();

        let value = json!({
            "chain": chain.id,
            "name": chain.name,
            "hops": hops,
            "warnings": warnings,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }

    println!("chain: {} ({})", chain.id, chain.name);
    print_hops(&chain);
    println!();
    println!("configuration is valid");
    Ok(())
}

async fn test(config_path: &PathBuf, args: TestArgs, json_output: bool) -> anyhow::Result<()> {
    if args.timeout_ms == 0 {
        bail!("--timeout-ms must be greater than zero");
    }

    let config =
        Config::load(config_path).with_context(|| format!("loading {}", config_path.display()))?;
    for warning in config.warnings() {
        eprintln!("warning: {warning}");
    }
    eprintln!("warning: {PREVIEW_WARNING}");

    let chain_id = args.chain.as_deref();
    let chain = config.chain(chain_id)?;
    let target =
        Target::parse(&args.target).with_context(|| format!("parsing target '{}'", args.target))?;

    let dialer =
        ChainDialer::new(chain.clone())?.with_timeout(Duration::from_millis(args.timeout_ms));

    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_millis(args.timeout_ms))
        .context("--timeout-ms is too large")?;
    let outcome = dialer
        .dial(&target)
        .await
        .with_context(|| format!("dialing {target} through chain '{}'", chain.id))?;

    let report = outcome.report;
    let mut tls_summary = None;

    let stream = if args.tls {
        let server_name = args.sni.clone().unwrap_or_else(|| target.host_string());
        let client = ClientTls::new(&server_name, args.ca_file.as_deref(), &[])
            .with_context(|| format!("configuring TLS to '{server_name}'"))?;
        let tls_stream = tokio::time::timeout_at(deadline, client.connect(outcome.stream))
            .await
            .context("target TLS handshake timed out")?
            .with_context(|| format!("TLS handshake with {server_name}"))?;
        let (_, connection) = tls_stream.get_ref();
        let version = connection
            .protocol_version()
            .map(|version| format!("{version:?}"))
            .unwrap_or_else(|| "unknown".to_owned());
        let cipher_suite = connection
            .negotiated_cipher_suite()
            .map(|suite| format!("{:?}", suite.suite()))
            .unwrap_or_else(|| "unknown".to_owned());
        tls_summary = Some(TlsSummary {
            version,
            cipher_suite,
        });
        Some(tls_stream)
    } else {
        None
    };

    if json_output {
        let result = TestReport {
            chain: &chain.id,
            name: &chain.name,
            target: target.authority(),
            steps: report
                .steps
                .iter()
                .map(|step| StepReport {
                    hop: step.hop,
                    kind: step.kind.as_str(),
                    duration_ms: step.duration.as_secs_f64() * 1000.0,
                })
                .collect(),
            total_ms: report.total.as_secs_f64() * 1000.0,
            tls: tls_summary,
        };
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("chain: {} ({})", chain.id, chain.name);
        print_hops(&chain);
        println!("target: {target}");
        println!();
        print_report(&report);
        if let Some(tls) = &tls_summary {
            println!();
            println!("TLS to target: {}, {}", tls.version, tls.cipher_suite);
        }
    }

    if let Some(mut stream) = stream {
        use tokio::io::AsyncWriteExt;
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.shutdown()).await;
    }

    Ok(())
}

fn print_hops(chain: &Chain) {
    for (index, hop) in chain.hops.iter().enumerate() {
        let auth = if hop.auth.is_some() {
            " auth=configured"
        } else {
            ""
        };
        let tls = if hop.is_encrypted() { " tls" } else { "" };
        println!(
            "  {}. {:<14} {:<32} timeout={}ms{}{}",
            index + 1,
            hop.protocol.as_str(),
            hop.endpoint(),
            hop.timeout.as_millis(),
            tls,
            auth
        );
    }
}

fn print_report(report: &DialReport) {
    println!("steps:");
    for step in &report.steps {
        println!(
            "  hop {}  {:<16} {:>9.2} ms",
            step.hop,
            step.kind.as_str(),
            step.duration.as_secs_f64() * 1000.0
        );
    }
    println!(
        "total to target: {:.2} ms",
        report.total.as_secs_f64() * 1000.0
    );
}

fn init_tracing(verbosity: u8) {
    let default = match verbosity {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

#[derive(Debug, Serialize)]
struct TestReport<'a> {
    chain: &'a str,
    name: &'a str,
    target: String,
    steps: Vec<StepReport>,
    total_ms: f64,
    tls: Option<TlsSummary>,
}

#[derive(Debug, Serialize)]
struct StepReport {
    hop: usize,
    kind: &'static str,
    duration_ms: f64,
}

#[derive(Debug, Serialize)]
struct TlsSummary {
    version: String,
    cipher_suite: String,
}
