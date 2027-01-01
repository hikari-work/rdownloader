//! Workspace tasks: legacy plugin inventory scan and manifest/fixture checks.

mod corpus;
mod dialect;
mod fixtures;
mod inventory;
mod java_eval;
mod ledger;
mod manifests;
mod report;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use thiserror::Error;

#[derive(Debug, Parser)]
#[command(
    name = "xtask",
    version,
    about = "RDownloader workspace tasks: plugin inventory, manifest validation, fixture checks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan legacy Java @HostPlugin/@DecrypterPlugin annotations and emit inventory JSON
    Inventory {
        /// Legacy plugin source root containing hoster/ and decrypter/
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        /// Output catalog JSON path; prints to stdout when omitted
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Output decrypter ledger JSON path
        #[arg(long, value_name = "PATH")]
        ledger: Option<PathBuf>,
        /// Output URL dialect exceptions JSON path
        #[arg(long, value_name = "PATH")]
        exceptions: Option<PathBuf>,
        /// Output golden URL corpus directory
        #[arg(long, value_name = "PATH")]
        fixtures_dir: Option<PathBuf>,
    },
    /// Validate plugin manifest JSON files; exits non-zero when any manifest is invalid
    VerifyManifests {
        /// Manifest JSON file or directory scanned recursively
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
    /// Check tests/fixtures presence and readability
    FixturesVerify,
    /// Validate tracked crawler catalog artifacts offline (inventory, ledger, exceptions, corpus)
    CrawlerReport,
}

#[derive(Debug, Error)]
enum XtaskError {
    #[error(transparent)]
    Inventory(#[from] inventory::InventoryError),
    #[error(transparent)]
    Manifest(#[from] manifests::ManifestError),
    #[error(transparent)]
    Fixture(#[from] fixtures::FixtureError),
    #[error(transparent)]
    Ledger(#[from] ledger::LedgerError),
    #[error(transparent)]
    Corpus(#[from] corpus::CorpusError),
    #[error(transparent)]
    Dialect(#[from] dialect::DialectError),
    #[error(transparent)]
    Report(#[from] report::ReportError),
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask crate lives under the workspace root")
        .to_path_buf()
}

fn run(cli: Cli) -> Result<ExitCode, XtaskError> {
    match cli.command {
        Command::Inventory {
            source,
            out,
            ledger,
            exceptions,
            fixtures_dir,
        } => {
            let root = workspace_root();
            let source = source.unwrap_or_else(|| root.join("../JDownloader/src/jd/plugins"));
            let inventory = inventory::scan(&source)?;
            eprintln!(
                "inventory: {} hoster(s), {} decrypter(s), {} instances from {}",
                inventory.counts.hosters,
                inventory.counts.decrypters,
                inventory.counts.decrypter_instances,
                source.display()
            );
            let (fixtures, fixture_notes) = corpus::generate_corpus(&inventory);
            let fixtures_dir =
                fixtures_dir.unwrap_or_else(|| root.join("tests/fixtures/plugin_urls"));
            corpus::write_corpus(&fixtures, &fixtures_dir)?;
            let ledger_data = ledger::build_ledger(&inventory, &fixture_notes);
            let ledger_path = ledger.unwrap_or_else(|| {
                root.parent()
                    .unwrap_or(&root)
                    .join("docs/rust-gpui/_generated/crawler-ledger.json")
            });
            ledger::write_ledger(&ledger_data, &ledger_path)?;
            eprintln!("ledger: wrote {}", ledger_path.display());
            let exceptions_data = dialect::build_exceptions(&inventory);
            let exceptions_path = exceptions.unwrap_or_else(|| {
                root.parent()
                    .unwrap_or(&root)
                    .join("docs/rust-gpui/_generated/url-dialect-exceptions.json")
            });
            dialect::write_exceptions(&exceptions_data, &exceptions_path)?;
            eprintln!("exceptions: wrote {}", exceptions_path.display());
            eprintln!(
                "crawler: {} fixture file(s), {} exception(s), {} pending ledger entries",
                fixtures.len(),
                exceptions_data.exceptions.len(),
                ledger_data.totals.pending
            );
            match out {
                Some(path) => {
                    inventory::write_inventory(&inventory, &path)?;
                    eprintln!("inventory: wrote {}", path.display());
                }
                None => print!("{}", inventory::render_json(&inventory)?),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::VerifyManifests { dir } => {
            let report = manifests::verify_manifests(&dir)?;
            for issue in &report.issues {
                eprintln!("error: {issue}");
            }
            eprintln!(
                "verify-manifests: {} validated, {} skipped, {} issue(s)",
                report.validated,
                report.skipped,
                report.issues.len()
            );
            Ok(if report.is_valid() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::FixturesVerify => {
            let root = workspace_root().join("tests/fixtures");
            let report = fixtures::verify_fixtures(&root)?;
            if report.present {
                eprintln!(
                    "fixtures-verify: {} file(s), {} byte(s), {} category(ies) under {}",
                    report.files,
                    report.bytes,
                    report.categories.len(),
                    root.display()
                );
                for (category, count) in &report.categories {
                    eprintln!("  {category}: {count}");
                }
            } else {
                eprintln!("fixtures-verify: {} not present; skipped", root.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::CrawlerReport => {
            let report = report::run_crawler_report(&workspace_root())?;
            for failure in &report.failures {
                eprintln!("error: {failure}");
            }
            eprintln!(
                "crawler-report: scanned={} native={} declarative={} wasm={} unsupported={} pending={}",
                report.scanned,
                report.native,
                report.declarative,
                report.wasm,
                report.unsupported,
                report.pending
            );
            let tiers: Vec<String> = report
                .tiers
                .iter()
                .map(|(tier, count)| format!("t{tier}={count}"))
                .collect();
            eprintln!("crawler-report: tiers {}", tiers.join(" "));
            eprintln!(
                "crawler-report: patterns checked={} exception-covered={} builtin={} fixtures={} cases={}",
                report.patterns_checked,
                report.exception_covered,
                report.builtin_patterns_checked,
                report.fixtures,
                report.cases
            );
            if report.is_valid() {
                eprintln!("crawler-report: all gates passed");
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!("crawler-report: {} gate failure(s)", report.failures.len());
                Ok(ExitCode::FAILURE)
            }
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
