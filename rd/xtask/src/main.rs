//! Workspace tasks: legacy plugin inventory scan and manifest/fixture checks.

mod fixtures;
mod inventory;
mod manifests;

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
        /// Output JSON path; prints to stdout when omitted
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Validate plugin manifest JSON files; exits non-zero when any manifest is invalid
    VerifyManifests {
        /// Manifest JSON file or directory scanned recursively
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
    /// Check tests/fixtures presence and readability
    FixturesVerify,
}

#[derive(Debug, Error)]
enum XtaskError {
    #[error(transparent)]
    Inventory(#[from] inventory::InventoryError),
    #[error(transparent)]
    Manifest(#[from] manifests::ManifestError),
    #[error(transparent)]
    Fixture(#[from] fixtures::FixtureError),
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask crate lives under the workspace root")
        .to_path_buf()
}

fn run(cli: Cli) -> Result<ExitCode, XtaskError> {
    match cli.command {
        Command::Inventory { source, out } => {
            let source =
                source.unwrap_or_else(|| workspace_root().join("../JDownloader/src/jd/plugins"));
            let inventory = inventory::scan(&source)?;
            eprintln!(
                "inventory: {} hoster(s), {} decrypter(s) from {}",
                inventory.counts.hosters,
                inventory.counts.decrypters,
                source.display()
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
