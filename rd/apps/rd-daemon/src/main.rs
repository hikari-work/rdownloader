//! `rd-daemon`: headless RDownloader host (docs/rust-gpui/03 §1 §6.8, 17 §7, 21 §3 task 9).

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rd_core::LinkOrigin;
use rd_host::cli::CliAction;
use rd_host::{
    apply_config, parse_daemon_from, resolve_home, try_forward, Cli, CliCommand, CliError, Host,
    HostHandle, InstanceError, InstanceGuard, RuntimeBuilder, FORWARD_TIMEOUT,
};

type ForwardItem = (Vec<String>, std::sync::mpsc::SyncSender<Result<(), String>>);

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let command = match parse_daemon_from(raw_args.clone()) {
        Ok(command) => command,
        Err(err) => {
            eprintln!("{}", err.render());
            std::process::exit(err.exit_code());
        }
    };
    let cli = match command {
        CliCommand::Help(text) | CliCommand::Version(text) => {
            print!("{text}");
            std::process::exit(0);
        }
        CliCommand::Run(cli) => cli,
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(rd_core::runtime::default_workers())
        .thread_name("rd-worker")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("failed to start runtime: {err}");
            std::process::exit(1);
        }
    };
    let code = runtime.block_on(run(cli, raw_args));
    runtime.shutdown_timeout(Duration::from_millis(500));
    std::process::exit(code);
}

fn init_tracing(console: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("RD_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if console {
        let _ = builder.with_writer(std::io::stdout).try_init();
    } else {
        let _ = builder.with_writer(std::io::stderr).try_init();
    }
}

/// Applies parsed CLI actions to a running host.
async fn run_actions(host: &HostHandle, cli: &Cli) -> Result<(), CliError> {
    for action in &cli.actions {
        match action {
            CliAction::AddLinks(values) => {
                for value in values {
                    let result = if value.contains("://") || value.starts_with("magnet:") {
                        host.add_links_text(value.clone(), LinkOrigin::StartParameter)
                            .await
                            .map(|_| ())
                    } else {
                        host.add_files(&[PathBuf::from(value)], LinkOrigin::StartParameter)
                            .await
                            .map(|_| ())
                    };
                    result.map_err(|err| CliError::Usage(err.to_string()))?;
                }
            }
            CliAction::AddContainers(paths) => {
                host.add_files(paths, LinkOrigin::AddContainerAction)
                    .await
                    .map_err(|err| CliError::Usage(err.to_string()))?;
            }
            CliAction::AddPasswords(passwords) => {
                host.add_extraction_passwords(passwords)
                    .map_err(|err| CliError::Usage(err.to_string()))?;
            }
            CliAction::Focus => {
                tracing::info!("focus is a UI-only command; ignored in headless daemon");
            }
            CliAction::Minimize => {
                tracing::info!("minimize is a UI-only command; ignored in headless daemon");
            }
            CliAction::Reconnect => {
                host.request_reconnect()
                    .map_err(|err| CliError::Usage(err.to_string()))?;
            }
            CliAction::Config(assignment) => {
                let config = host.config_service();
                apply_config(&config, std::slice::from_ref(assignment))?;
            }
        }
    }
    Ok(())
}

fn action_error_exit(err: &CliError) -> i32 {
    match err {
        CliError::Config(_) => err.exit_code(),
        _ => 1,
    }
}

fn print_startup(host: &Host) {
    println!("{} {}", rd_core::PRODUCT_FULL_NAME, rd_core::VERSION);
    println!("home: {}", host.paths().home().display());
    println!("config: {}", host.config_summary());
    println!("crates: {}", rd_host::crate_versions());
}

async fn run(cli: Cli, raw_args: Vec<String>) -> i32 {
    init_tracing(cli.console);
    let paths = match resolve_home(cli.home.as_deref()) {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let home = paths.home().to_path_buf();

    // Single-instance: forward to the running instance before touching state.db.
    if !cli.new_instance {
        if let Some(result) = try_forward(&home, &raw_args) {
            if result.ok {
                println!("forwarded to running instance");
                return 0;
            }
            tracing::warn!(message = ?result.message, "forward rejected; trying to acquire runtime");
        }
    }

    let (forward_tx, mut forward_rx) = tokio::sync::mpsc::unbounded_channel::<ForwardItem>();
    let guard = if cli.new_instance {
        None
    } else {
        let tx = forward_tx.clone();
        let callback = Arc::new(move |args: Vec<String>| -> Result<(), String> {
            let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
            tx.send((args, reply_tx))
                .map_err(|_| "host is not accepting commands".to_string())?;
            reply_rx
                .recv_timeout(FORWARD_TIMEOUT)
                .map_err(|_| "host did not answer in time".to_string())?
        });
        match InstanceGuard::acquire(&home, callback) {
            Ok(guard) => Some(guard),
            Err(InstanceError::LockHeld(_)) => {
                if let Some(result) = try_forward(&home, &raw_args) {
                    if result.ok {
                        println!("forwarded to running instance");
                        return 0;
                    }
                }
                eprintln!("another instance already holds {}", home.display());
                return 1;
            }
            Err(err) => {
                eprintln!("single-instance guard failed: {err}");
                return 1;
            }
        }
    };

    if cli
        .actions
        .iter()
        .any(|action| matches!(action, CliAction::Config(_)))
    {
        let config = match rd_config::ConfigService::open(paths.clone()) {
            Ok(config) => config,
            Err(err) => {
                eprintln!("config open failed: {err}");
                return 1;
            }
        };
        let assignments: Vec<_> = cli
            .actions
            .iter()
            .filter_map(|action| match action {
                CliAction::Config(assignment) => Some(assignment.clone()),
                _ => None,
            })
            .collect();
        if let Err(err) = apply_config(&config, &assignments) {
            eprintln!("{}", err.render());
            return action_error_exit(&err);
        }
        if let Err(err) = config.flush() {
            eprintln!("config flush failed: {err}");
            return 1;
        }
    }

    let host = match RuntimeBuilder::new().home(&home).build().await {
        Ok(host) => host,
        Err(err) => {
            eprintln!("host start failed: {err}");
            drop(guard);
            return 1;
        }
    };

    print_startup(&host);
    let handle = host.handle();

    // Forwarded invocations: parse, validate config, reply synchronously, then flush in background.
    {
        let handle = handle.clone();
        tokio::spawn(async move {
            while let Some((args, reply)) = forward_rx.recv().await {
                let outcome = match parse_daemon_from(args) {
                    Ok(CliCommand::Run(forward_cli)) => run_actions(&handle, &forward_cli)
                        .await
                        .map_err(|err| err.render()),
                    Ok(_) => Ok(()),
                    Err(err) => Err(err.render()),
                };
                let ok = outcome.is_ok();
                let _ = reply.send(outcome);
                if ok {
                    let background = handle.clone();
                    tokio::spawn(async move {
                        background.wait_crawl_settle(Duration::from_secs(2)).await;
                        if let Err(err) = background.flush().await {
                            tracing::warn!(%err, "forwarded flush failed");
                        }
                    });
                }
            }
        });
    }

    if let Some(legacy) = &cli.import_legacy {
        match host.import_legacy(legacy, cli.dry_run) {
            Ok(report) => match serde_json::to_string(&report) {
                Ok(json) => println!("import: {json}"),
                Err(_) => println!(
                    "import: counts={:?} issues={}",
                    report.counts,
                    report.issues.len()
                ),
            },
            Err(err) => {
                eprintln!("legacy import failed: {err}");
                let _ = host.shutdown().await;
                drop(guard);
                return 1;
            }
        }
    }
    if let Some(lang) = &cli.lang {
        tracing::info!(language = %lang, "language override requested");
    }

    if let Err(err) = run_actions(&handle, &cli).await {
        eprintln!("{}", err.render());
        let code = action_error_exit(&err);
        let _ = host.shutdown().await;
        drop(guard);
        return code;
    }

    let has_crawl_actions = cli
        .actions
        .iter()
        .any(|action| matches!(action, CliAction::AddLinks(_) | CliAction::AddContainers(_)));
    if has_crawl_actions {
        handle.wait_crawl_settle(Duration::from_secs(2)).await;
    }
    if let Err(err) = handle.flush().await {
        eprintln!("flush failed: {err}");
    }

    // One-shot legacy import exits after reporting.
    if cli.import_legacy.is_some() && cli.actions.is_empty() {
        let report = host.shutdown().await;
        println!(
            "shutdown: clean={} elapsed_ms={}",
            report.clean, report.elapsed_ms
        );
        drop(guard);
        return if report.clean { 0 } else { 1 };
    }

    println!("ready");
    let _ = std::io::stdout().flush();
    tracing::info!("runtime ready");

    let shutdown_requested = host.shutdown_requested();
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            if let Err(err) = result {
                tracing::warn!(%err, "ctrl-c handler failed");
            }
        }
        _ = shutdown_requested.cancelled() => {
            tracing::info!("shutdown requested through API");
        }
    }

    let shutdown = host.shutdown();
    tokio::pin!(shutdown);
    let mut second_signal = tokio::spawn(async {
        let _ = tokio::signal::ctrl_c().await;
    });
    let report = tokio::select! {
        result = &mut shutdown => result,
        _ = &mut second_signal => {
            eprintln!("second signal: skipping graceful shutdown");
            std::process::exit(130);
        }
    };
    drop(guard);
    println!(
        "shutdown: clean={} config_flushed={} clean_db={} elapsed_ms={}",
        report.clean, report.config_flushed, report.clean_db, report.elapsed_ms
    );
    if report.errors.is_empty() {
        0
    } else {
        for error in &report.errors {
            tracing::warn!(%error, "shutdown error");
        }
        1
    }
}
