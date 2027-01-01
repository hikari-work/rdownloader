//! Shared CLI grammar for `rdownloader` and `rd-daemon` (docs/rust-gpui/17 §7.3).
//!
//! Parsing returns a typed [`CliCommand`]; actions keep their command-line order.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Arg, ArgAction, Command};
use rd_config::registry::{self, ConfigKeyDef, TypeTag};
use rd_config::{ChangeOutcome, ConfigError, ConfigService};
use serde_json::Value;

/// Exit code for accepted commands.
pub const EXIT_OK: i32 = 0;
/// Exit code for unknown flags and malformed arguments.
pub const EXIT_USAGE: i32 = 2;
/// Exit code for config validation failures.
pub const EXIT_CONFIG: i32 = 3;

/// One ordered action in a CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Add URLs or raw text to the linkgrabber.
    AddLinks(Vec<String>),
    /// Add container files to the linkgrabber.
    AddContainers(Vec<PathBuf>),
    /// Add archive extraction passwords.
    AddPasswords(Vec<String>),
    /// Bring the running UI to the front.
    Focus,
    /// Minimize the running UI.
    Minimize,
    /// Trigger a reconnect.
    Reconnect,
    /// Apply a `Namespace.Key=value` config assignment.
    Config(ConfigAssignment),
}

/// Raw `--config Namespace.Key=value` assignment before registry validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAssignment {
    /// `Namespace.Key` as written by the user.
    pub key: String,
    /// Raw value text.
    pub value: String,
}

/// Parsed CLI invocation, with actions in argument order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cli {
    /// Explicit `--home` override.
    pub home: Option<PathBuf>,
    /// `-n/--new-instance` bypasses the single-instance guard.
    pub new_instance: bool,
    /// `--import-legacy <dir>` source directory.
    pub import_legacy: Option<PathBuf>,
    /// `--dry-run` applies only to `--import-legacy`.
    pub dry_run: bool,
    /// `--console` logs to stdout/stderr.
    pub console: bool,
    /// `--lang <code>` language override.
    pub lang: Option<String>,
    /// Ordered actions.
    pub actions: Vec<CliAction>,
}

/// Typed result of parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Run the runtime with the parsed invocation.
    Run(Cli),
    /// Print help text and exit 0.
    Help(String),
    /// Print version and exit 0.
    Version(String),
}

/// CLI parse or config validation failure.
#[derive(Debug)]
pub enum CliError {
    /// Usage error from clap (exit 2).
    Clap(clap::Error),
    /// Malformed argument shape (exit 2).
    Usage(String),
    /// Registry validation failure (exit 3).
    Config(String),
}

impl CliError {
    /// Process exit code for this error.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Clap(_) | Self::Usage(_) => EXIT_USAGE,
            Self::Config(_) => EXIT_CONFIG,
        }
    }

    /// Renders the error for stderr.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::Clap(err) => err.render().to_string(),
            Self::Usage(msg) | Self::Config(msg) => msg.clone(),
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render())
    }
}

impl std::error::Error for CliError {}

impl From<clap::Error> for CliError {
    fn from(value: clap::Error) -> Self {
        Self::Clap(value)
    }
}

fn legacy_alias(arg: &str) -> Option<&'static str> {
    match arg {
        "-add-links" | "-add-link" => Some("--add-links"),
        "-add-containers" | "-add-container" => Some("--add-containers"),
        "-add-passwords" | "-add-password" => Some("--add-passwords"),
        "-config" => Some("--config"),
        "-focus" | "-afterupdate" => Some("--focus"),
        "-minimize" | "-m" => Some("--minimize"),
        "-reconnect" | "-r" => Some("--reconnect"),
        "-console" => Some("--console"),
        "-lang" => Some("--lang"),
        "-import-legacy" => Some("--import-legacy"),
        "-dry-run" => Some("--dry-run"),
        "-version" => Some("--version"),
        "-help" | "-?" => Some("--help"),
        _ => None,
    }
}

fn normalize_args(args: Vec<String>) -> Vec<OsString> {
    args.into_iter()
        .enumerate()
        .map(|(idx, arg)| {
            if idx == 0 {
                OsString::from(arg)
            } else {
                OsString::from(legacy_alias(&arg).unwrap_or(arg.as_str()))
            }
        })
        .collect()
}

fn command(program: &'static str) -> Command {
    Command::new(program)
        .version(rd_core::VERSION)
        .about("RDownloader headless host and CLI")
        .disable_help_subcommand(true)
        .arg(
            Arg::new("home")
                .long("home")
                .value_name("DIR")
                .env("RD_HOME")
                .num_args(1)
                .help("Application home directory (default: RD_HOME or platform data dir)"),
        )
        .arg(
            Arg::new("new-instance")
                .short('n')
                .long("new-instance")
                .action(ArgAction::SetTrue)
                .help("Start a new instance even if one is already running"),
        )
        .arg(
            Arg::new("add-links")
                .short('a')
                .long("add-links")
                .visible_alias("add-link")
                .value_name("URL")
                .num_args(1..)
                .action(ArgAction::Append)
                .help("Add links to the linkgrabber"),
        )
        .arg(
            Arg::new("add-containers")
                .long("add-containers")
                .visible_alias("add-container")
                .value_name("FILE")
                .num_args(1..)
                .action(ArgAction::Append)
                .help("Add container files to the linkgrabber"),
        )
        .arg(
            Arg::new("add-passwords")
                .short('p')
                .long("add-passwords")
                .visible_alias("add-password")
                .value_name("PASSWORD")
                .num_args(1..)
                .action(ArgAction::Append)
                .help("Add archive extraction passwords"),
        )
        .arg(
            Arg::new("focus")
                .long("focus")
                .action(ArgAction::SetTrue)
                .help("Bring the running window to the front"),
        )
        .arg(
            Arg::new("minimize")
                .long("minimize")
                .action(ArgAction::SetTrue)
                .help("Minimize the running window"),
        )
        .arg(
            Arg::new("reconnect")
                .long("reconnect")
                .action(ArgAction::SetTrue)
                .help("Trigger a reconnect"),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("Namespace.Key=value")
                .num_args(1)
                .action(ArgAction::Append)
                .help("Set a configuration value (repeatable)"),
        )
        .arg(
            Arg::new("import-legacy")
                .long("import-legacy")
                .value_name("DIR")
                .num_args(1)
                .help("Import a legacy JDownloader home directory"),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue)
                .help("Report what --import-legacy would do without writing"),
        )
        .arg(
            Arg::new("console")
                .long("console")
                .action(ArgAction::SetTrue)
                .help("Log to stdout/stderr"),
        )
        .arg(
            Arg::new("lang")
                .long("lang")
                .value_name("CODE")
                .num_args(1)
                .help("Override the interface language"),
        )
        .arg(
            Arg::new("paths")
                .value_name("PATH")
                .num_args(0..)
                .action(ArgAction::Append)
                .help("Positional files or URLs added as links or containers"),
        )
}

/// Parses arguments for the `rdownloader` grammar. The first item is argv0.
pub fn parse_from(args: Vec<String>) -> Result<CliCommand, CliError> {
    parse_for("rdownloader", args)
}

/// Parses arguments for the `rd-daemon` grammar. The first item is argv0.
pub fn parse_daemon_from(args: Vec<String>) -> Result<CliCommand, CliError> {
    parse_for("rd-daemon", args)
}

/// Parses arguments using `program` as the displayed binary name.
pub fn parse_for(program: &'static str, args: Vec<String>) -> Result<CliCommand, CliError> {
    let normalized = normalize_args(args);
    let matches = match command(program).try_get_matches_from(normalized) {
        Ok(matches) => matches,
        Err(err) => {
            return match err.kind() {
                clap::error::ErrorKind::DisplayHelp => Ok(CliCommand::Help(err.to_string())),
                clap::error::ErrorKind::DisplayVersion => Ok(CliCommand::Version(err.to_string())),
                _ => Err(CliError::Clap(err)),
            };
        }
    };

    let home = matches.get_one::<String>("home").map(PathBuf::from);
    let new_instance = matches.get_flag("new-instance");
    let import_legacy = matches
        .get_one::<String>("import-legacy")
        .map(PathBuf::from);
    let dry_run = matches.get_flag("dry-run");
    let console = matches.get_flag("console");
    let lang = matches.get_one::<String>("lang").cloned();

    let mut ordered: Vec<(usize, CliAction)> = Vec::new();

    if let Some(indices) = matches.indices_of("add-links") {
        for (index, value) in
            indices.zip(matches.get_many::<String>("add-links").unwrap_or_default())
        {
            ordered.push((index, CliAction::AddLinks(vec![value.clone()])));
        }
    }
    if let Some(indices) = matches.indices_of("add-containers") {
        for (index, value) in indices.zip(
            matches
                .get_many::<String>("add-containers")
                .unwrap_or_default(),
        ) {
            ordered.push((index, CliAction::AddContainers(vec![PathBuf::from(value)])));
        }
    }
    if let Some(indices) = matches.indices_of("add-passwords") {
        for (index, value) in indices.zip(
            matches
                .get_many::<String>("add-passwords")
                .unwrap_or_default(),
        ) {
            ordered.push((index, CliAction::AddPasswords(vec![value.clone()])));
        }
    }
    if let Some(indices) = matches.indices_of("config") {
        for (index, value) in indices.zip(matches.get_many::<String>("config").unwrap_or_default())
        {
            let (key, val) = value.split_once('=').ok_or_else(|| {
                CliError::Usage(format!(
                    "invalid --config value `{value}`: expected Namespace.Key=value"
                ))
            })?;
            if !key.contains('.') {
                return Err(CliError::Usage(format!(
                    "invalid --config key `{key}`: expected Namespace.Key"
                )));
            }
            ordered.push((
                index,
                CliAction::Config(ConfigAssignment {
                    key: key.to_string(),
                    value: val.to_string(),
                }),
            ));
        }
    }
    for flag in ["focus", "minimize", "reconnect"] {
        if matches.get_flag(flag) {
            if let Some(index) = matches.index_of(flag) {
                let action = match flag {
                    "focus" => CliAction::Focus,
                    "minimize" => CliAction::Minimize,
                    _ => CliAction::Reconnect,
                };
                ordered.push((index, action));
            }
        }
    }
    if let Some(indices) = matches.indices_of("paths") {
        for (index, value) in indices.zip(matches.get_many::<String>("paths").unwrap_or_default()) {
            if is_container_path(value) {
                ordered.push((index, CliAction::AddContainers(vec![PathBuf::from(value)])));
            } else {
                ordered.push((index, CliAction::AddLinks(vec![value.clone()])));
            }
        }
    }

    ordered.sort_by_key(|(index, _)| *index);
    let actions = ordered.into_iter().map(|(_, action)| action).collect();

    Ok(CliCommand::Run(Cli {
        home,
        new_instance,
        import_legacy,
        dry_run,
        console,
        lang,
        actions,
    }))
}

/// Container extensions recognized by the built-in container parsers.
pub fn is_container_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".dlc", ".nzb", ".sfdl", ".url"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Resolves a `Namespace.Key` pair, accepting legacy interface aliases.
fn lookup_def(key: &str) -> Result<(String, String, &'static dyn ConfigKeyDef), CliError> {
    let (namespace, name) = key.split_once('.').ok_or_else(|| {
        CliError::Usage(format!(
            "invalid config key `{key}`: expected Namespace.Key"
        ))
    })?;
    let namespace = registry::resolve_namespace_alias(namespace).unwrap_or(namespace);
    let def = registry::lookup(namespace, name)
        .ok_or_else(|| CliError::Config(format!("unknown config key: {key}")))?;
    Ok((namespace.to_string(), name.to_string(), def))
}

/// Coerces a raw CLI string into a JSON value for the target key type.
fn coerce(def: &dyn ConfigKeyDef, raw: &str) -> Result<Value, CliError> {
    let id = def.id();
    match def.type_tag() {
        TypeTag::Bool => raw.parse::<bool>().map(Value::Bool).map_err(|_| {
            CliError::Config(format!("invalid value for {id}: expected true or false"))
        }),
        TypeTag::Int | TypeTag::Long => raw
            .parse::<i64>()
            .map(|n| Value::Number(n.into()))
            .map_err(|_| CliError::Config(format!("invalid value for {id}: expected an integer"))),
        TypeTag::String | TypeTag::Enum | TypeTag::Color | TypeTag::Secret => {
            Ok(Value::String(raw.to_string()))
        }
        TypeTag::StringList | TypeTag::RuleList | TypeTag::Object => serde_json::from_str(raw)
            .map_err(|e| CliError::Config(format!("invalid value for {id}: {e}"))),
    }
}

/// Validates and applies CLI config assignments through the registry.
///
/// Every assignment is validated before any value is written, so a rejected
/// assignment leaves the service untouched. Failures map to exit code 3.
pub fn apply_config(
    cfg: &ConfigService,
    assignments: &[ConfigAssignment],
) -> Result<Vec<ChangeOutcome>, CliError> {
    let mut prepared = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        let (namespace, key, def) = lookup_def(&assignment.key)?;
        let value = coerce(def, &assignment.value)?;
        let valid = def
            .validate_json(&value)
            .map_err(|e| CliError::Config(format!("invalid value for {}: {e}", def.id())))?;
        prepared.push((namespace, key, valid));
    }
    let mut outcomes = Vec::with_capacity(prepared.len());
    for (namespace, key, value) in prepared {
        let outcome = cfg
            .set(&namespace, &key, value)
            .map_err(|e: ConfigError| CliError::Config(e.to_string()))?;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_config::AppPaths;
    use rd_core::testkit::TempHome;

    fn args(list: &[&str]) -> Vec<String> {
        std::iter::once("rd-daemon")
            .chain(list.iter().copied())
            .map(str::to_string)
            .collect()
    }

    fn run(list: &[&str]) -> Cli {
        match parse_from(args(list)).expect("parse ok") {
            CliCommand::Run(cli) => cli,
            other => panic!("expected run, got {other:?}"),
        }
    }

    #[test]
    fn grammar_parses_flags_and_preserves_action_order() {
        let cli = run(&[
            "--home",
            "/tmp/rd",
            "-n",
            "--add-links",
            "http://a.test/1",
            "--config",
            "general.MaxSimultaneDownloads=5",
            "-config",
            "general.MaxChunksPerFile=2",
            "--add-passwords",
            "pw1",
            "--focus",
            "--add-containers",
            "pack.dlc",
            "--reconnect",
            "http://b.test/2",
            "--lang",
            "de",
            "--console",
        ]);
        assert_eq!(cli.home, Some(PathBuf::from("/tmp/rd")));
        assert!(cli.new_instance);
        assert!(cli.console);
        assert_eq!(cli.lang.as_deref(), Some("de"));
        assert_eq!(
            cli.actions,
            vec![
                CliAction::AddLinks(vec!["http://a.test/1".to_string()]),
                CliAction::Config(ConfigAssignment {
                    key: "general.MaxSimultaneDownloads".into(),
                    value: "5".into(),
                }),
                CliAction::Config(ConfigAssignment {
                    key: "general.MaxChunksPerFile".into(),
                    value: "2".into(),
                }),
                CliAction::AddPasswords(vec!["pw1".into()]),
                CliAction::Focus,
                CliAction::AddContainers(vec![PathBuf::from("pack.dlc")]),
                CliAction::Reconnect,
                CliAction::AddLinks(vec!["http://b.test/2".into()]),
            ]
        );
    }

    #[test]
    fn positional_container_and_link_args_are_classified() {
        let cli = run(&["items.nzb", "https://e.test/f.bin", "pack.sfdl"]);
        assert_eq!(
            cli.actions,
            vec![
                CliAction::AddContainers(vec![PathBuf::from("items.nzb")]),
                CliAction::AddLinks(vec!["https://e.test/f.bin".into()]),
                CliAction::AddContainers(vec![PathBuf::from("pack.sfdl")]),
            ]
        );
    }

    #[test]
    fn help_and_version_are_typed_outcomes() {
        assert!(matches!(
            parse_from(args(&["--help"])).expect("help"),
            CliCommand::Help(_)
        ));
        match parse_from(args(&["--version"])).expect("version") {
            CliCommand::Version(text) => assert!(text.contains(rd_core::VERSION)),
            other => panic!("expected version, got {other:?}"),
        }
    }

    #[test]
    fn unknown_flags_exit_two() {
        let err = parse_from(args(&["--definitely-not-a-flag"])).expect_err("unknown flag");
        assert_eq!(err.exit_code(), EXIT_USAGE);
        assert!(matches!(err, CliError::Clap(_)));
    }

    #[test]
    fn malformed_config_assignment_is_usage_error() {
        let err =
            parse_from(args(&["--config", "general.MaxSimultaneDownloads"])).expect_err("no =");
        assert_eq!(err.exit_code(), EXIT_USAGE);
        let err = parse_from(args(&["--config", "not a key=1"])).expect_err("no dot");
        assert_eq!(err.exit_code(), EXIT_USAGE);
    }

    #[test]
    fn config_validation_errors_exit_three_and_apply_nothing() {
        let home = TempHome::new().expect("temp home");
        let paths = AppPaths::from_home(home.root());
        let cfg = ConfigService::open(paths).expect("open config");
        let err = apply_config(
            &cfg,
            &[
                ConfigAssignment {
                    key: "general.MaxSimultaneDownloads".into(),
                    value: "999".into(),
                },
                ConfigAssignment {
                    key: "general.MaxChunksPerFile".into(),
                    value: "4".into(),
                },
            ],
        )
        .expect_err("out of range");
        assert_eq!(err.exit_code(), EXIT_CONFIG);
        assert!(matches!(err, CliError::Config(_)));
        assert_eq!(
            cfg.get_key(&rd_config::general::MAX_CHUNKS_PER_FILE),
            1,
            "nothing applied before validation passed"
        );

        let err = apply_config(
            &cfg,
            &[ConfigAssignment {
                key: "general.NoSuchKey".into(),
                value: "1".into(),
            }],
        )
        .expect_err("unknown key");
        assert_eq!(err.exit_code(), EXIT_CONFIG);

        let outcomes = apply_config(
            &cfg,
            &[
                ConfigAssignment {
                    key: "general.MaxSimultaneDownloads".into(),
                    value: "5".into(),
                },
                ConfigAssignment {
                    key: "GeneralSettings.MaxChunksPerFile".into(),
                    value: "2".into(),
                },
            ],
        )
        .expect("valid assignments");
        assert_eq!(outcomes.len(), 2);
        assert_eq!(cfg.get_key(&rd_config::general::MAX_SIMULTANE_DOWNLOADS), 5);
        assert_eq!(cfg.get_key(&rd_config::general::MAX_CHUNKS_PER_FILE), 2);
    }
}
