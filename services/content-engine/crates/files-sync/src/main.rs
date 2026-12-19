//! `files-sync` CLI binary (sync, watch, status, bench).

use files_sync::client::SyncClient;
use files_sync::config::{
    parse_base_url, AuthConfig, SyncConfig, DEFAULT_CHUNK_SIZE_BYTES, DEFAULT_CONCURRENCY,
    DEFAULT_POLL_INTERVAL_MS, DEFAULT_REQUEST_TIMEOUT_SECS,
};
use files_sync::engine::{read_status, run_sync_once, run_watch};
use files_sync::SyncError;
use serde::Serialize;
use std::env;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::sync::watch;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BenchReport {
    iterations: usize,
    concurrency: usize,
    chunk_size_bytes: usize,
    total_elapsed_ms: u64,
    runs: Vec<files_sync::engine::SyncSummary>,
}

fn next_arg_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, SyncError> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| SyncError::InvalidInput(format!("missing value for {flag}")))
}

struct ParsedCli {
    command: String,
    server: Option<String>,
    folder_id: Option<String>,
    dir: Option<PathBuf>,
    bearer_token: Option<String>,
    tenant_id: Option<String>,
    user_id: Option<String>,
    chunk_size: usize,
    concurrency: usize,
    timeout_secs: u64,
    poll_ms: u64,
    iterations: usize,
    allow_non_loopback: bool,
}

fn parse_cli(args: &[String]) -> Result<ParsedCli, SyncError> {
    let command = args.get(1).cloned().ok_or_else(|| {
        SyncError::InvalidInput("usage: files-sync <sync|watch|status|bench> [options]".to_string())
    })?;
    let mut parsed = ParsedCli {
        command,
        server: env::var("FILES_SYNC_SERVER").ok(),
        folder_id: env::var("FILES_SYNC_FOLDER_ID").ok(),
        dir: env::var("FILES_SYNC_DIR").ok().map(PathBuf::from),
        bearer_token: env::var("FILES_SYNC_BEARER_TOKEN").ok(),
        tenant_id: env::var("FILES_SYNC_TENANT_ID").ok(),
        user_id: env::var("FILES_SYNC_USER_ID").ok(),
        chunk_size: DEFAULT_CHUNK_SIZE_BYTES,
        concurrency: DEFAULT_CONCURRENCY,
        timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        poll_ms: DEFAULT_POLL_INTERVAL_MS,
        iterations: 1,
        allow_non_loopback: false,
    };

    let mut i = 2usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--server" => parsed.server = Some(next_arg_value(args, &mut i, flag)?),
            "--folder-id" => parsed.folder_id = Some(next_arg_value(args, &mut i, flag)?),
            "--dir" => parsed.dir = Some(PathBuf::from(next_arg_value(args, &mut i, flag)?)),
            "--bearer-token" => parsed.bearer_token = Some(next_arg_value(args, &mut i, flag)?),
            "--tenant-id" => parsed.tenant_id = Some(next_arg_value(args, &mut i, flag)?),
            "--user-id" => parsed.user_id = Some(next_arg_value(args, &mut i, flag)?),
            "--chunk-size" => {
                parsed.chunk_size = next_arg_value(args, &mut i, flag)?
                    .parse::<usize>()
                    .map_err(|_| SyncError::InvalidInput("invalid --chunk-size".to_string()))?;
            }
            "--concurrency" => {
                parsed.concurrency = next_arg_value(args, &mut i, flag)?
                    .parse::<usize>()
                    .map_err(|_| SyncError::InvalidInput("invalid --concurrency".to_string()))?;
            }
            "--timeout-secs" => {
                parsed.timeout_secs = next_arg_value(args, &mut i, flag)?
                    .parse::<u64>()
                    .map_err(|_| SyncError::InvalidInput("invalid --timeout-secs".to_string()))?;
            }
            "--poll-ms" => {
                parsed.poll_ms = next_arg_value(args, &mut i, flag)?
                    .parse::<u64>()
                    .map_err(|_| SyncError::InvalidInput("invalid --poll-ms".to_string()))?;
            }
            "--iterations" => {
                parsed.iterations = next_arg_value(args, &mut i, flag)?
                    .parse::<usize>()
                    .map_err(|_| SyncError::InvalidInput("invalid --iterations".to_string()))?;
            }
            "--allow-non-loopback" => parsed.allow_non_loopback = true,
            other => {
                return Err(SyncError::InvalidInput(format!(
                    "unknown argument: {other}"
                )));
            }
        }
        i += 1;
    }
    Ok(parsed)
}

fn build_config(cli: &ParsedCli) -> Result<SyncConfig, SyncError> {
    let server = cli
        .server
        .as_deref()
        .ok_or_else(|| SyncError::InvalidInput("--server is required".to_string()))?;
    let folder_id = cli
        .folder_id
        .clone()
        .ok_or_else(|| SyncError::InvalidInput("--folder-id is required".to_string()))?;
    let local_dir = cli
        .dir
        .clone()
        .ok_or_else(|| SyncError::InvalidInput("--dir is required".to_string()))?;
    let auth = if let Some(tok) = &cli.bearer_token {
        AuthConfig::Bearer(tok.clone())
    } else if let (Some(t), Some(u)) = (&cli.tenant_id, &cli.user_id) {
        AuthConfig::TestHeaders {
            tenant_id: t.clone(),
            user_id: u.clone(),
        }
    } else {
        return Err(SyncError::InvalidInput(
            "provide --bearer-token (or FILES_SYNC_BEARER_TOKEN) or --tenant-id + --user-id"
                .to_string(),
        ));
    };
    let base_url = parse_base_url(server, cli.allow_non_loopback)?;
    let cfg = SyncConfig {
        base_url,
        folder_id,
        local_dir,
        auth,
        chunk_size_bytes: cli.chunk_size,
        concurrency: cli.concurrency,
        request_timeout: Duration::from_secs(cli.timeout_secs.max(1)),
        poll_interval: Duration::from_millis(cli.poll_ms.max(50)),
    };
    cfg.validate()?;
    Ok(cfg)
}

async fn run() -> Result<(), SyncError> {
    let args: Vec<String> = env::args().collect();
    let cli = parse_cli(&args)?;

    match cli.command.as_str() {
        "status" => {
            let dir = cli
                .dir
                .as_deref()
                .ok_or_else(|| SyncError::InvalidInput("--dir is required".to_string()))?;
            let report = read_status(dir, cli.folder_id.as_deref())?;
            println!(
                "{}",
                serde_json::to_string(&report)
                    .map_err(|e| SyncError::Protocol(format!("serialize status: {e}")))?
            );
            Ok(())
        }
        "sync" => {
            let cfg = build_config(&cli)?;
            let client =
                SyncClient::new(cfg.base_url.clone(), cfg.auth.clone(), cfg.request_timeout)?;
            let summary = run_sync_once(&client, &cfg).await?;
            println!(
                "{}",
                serde_json::to_string(&summary)
                    .map_err(|e| SyncError::Protocol(format!("serialize summary: {e}")))?
            );
            Ok(())
        }
        "watch" => {
            let cfg = build_config(&cli)?;
            let client =
                SyncClient::new(cfg.base_url.clone(), cfg.auth.clone(), cfg.request_timeout)?;
            let (tx, rx) = watch::channel(false);
            let tx_sig = tx.clone();
            tokio::spawn(async move {
                wait_for_shutdown().await;
                let _ = tx_sig.send(true);
            });
            run_watch(&client, &cfg, rx).await
        }
        "bench" => {
            let cfg = build_config(&cli)?;
            let client =
                SyncClient::new(cfg.base_url.clone(), cfg.auth.clone(), cfg.request_timeout)?;
            let iterations = cli.iterations.max(1);
            let start = Instant::now();
            let mut runs = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                runs.push(run_sync_once(&client, &cfg).await?);
            }
            let report = BenchReport {
                iterations,
                concurrency: cfg.concurrency,
                chunk_size_bytes: cfg.chunk_size_bytes,
                total_elapsed_ms: start.elapsed().as_millis() as u64,
                runs,
            };
            println!(
                "{}",
                serde_json::to_string(&report)
                    .map_err(|e| SyncError::Protocol(format!("serialize bench: {e}")))?
            );
            Ok(())
        }
        other => Err(SyncError::InvalidInput(format!("unknown command: {other}"))),
    }
}

#[cfg(unix)]
async fn wait_for_shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = run().await {
        tracing::error!(error = %err, "files-sync exited with error");
        let code = if err.is_auth_revoked() { 2 } else { 1 };
        std::process::exit(code);
    }
}
