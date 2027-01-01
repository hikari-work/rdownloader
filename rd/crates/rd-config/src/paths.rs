//! Application home resolution and directory layout.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::ConfigError;

/// Resolved application home (`<home>`) and all derived paths.
///
/// Resolution order: explicit path > `RD_HOME` environment variable >
/// `dirs::data_dir()/RDownloader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    home: PathBuf,
}

impl AppPaths {
    /// Environment variable overriding the default home.
    pub const HOME_ENV: &'static str = "RD_HOME";
    /// Product directory name under the platform data dir.
    pub const DIR_NAME: &'static str = "RDownloader";
    /// Lock file name under the home.
    pub const LOCK_FILE: &'static str = "rd.lock";

    /// Resolves the home directory from an explicit path, `RD_HOME`, or the
    /// platform data directory.
    pub fn resolve(explicit: Option<&Path>) -> Result<Self, ConfigError> {
        if let Some(path) = explicit {
            return Ok(Self::from_home(path));
        }
        if let Ok(env_home) = std::env::var(Self::HOME_ENV) {
            let trimmed = env_home.trim();
            if !trimmed.is_empty() {
                return Ok(Self::from_home(PathBuf::from(trimmed)));
            }
        }
        let data = dirs::data_dir().ok_or_else(|| ConfigError::Invalid {
            key: "home".to_owned(),
            reason: "platform data directory unavailable".to_owned(),
        })?;
        Ok(Self::from_home(data.join(Self::DIR_NAME)))
    }

    /// Wraps an explicit home directory without touching the filesystem.
    #[must_use]
    pub fn from_home(path: impl Into<PathBuf>) -> Self {
        Self { home: path.into() }
    }

    /// Application home root.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// SQLite state database path.
    #[must_use]
    pub fn state_db(&self) -> PathBuf {
        self.home.join("state.db")
    }

    /// Configuration directory (`<home>/cfg`).
    #[must_use]
    pub fn cfg_dir(&self) -> PathBuf {
        self.home.join("cfg")
    }

    /// Per-plugin configuration directory (`<home>/cfg/plugins`).
    #[must_use]
    pub fn plugin_config_dir(&self) -> PathBuf {
        self.cfg_dir().join("plugins")
    }

    /// Log directory.
    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.home.join("logs")
    }

    /// Scratch directory.
    #[must_use]
    pub fn tmp_dir(&self) -> PathBuf {
        self.home.join("tmp")
    }

    /// Cache directory.
    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.home.join("cache")
    }

    /// Backup directory.
    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.home.join("backups")
    }

    /// Installed plugins directory.
    #[must_use]
    pub fn plugins_dir(&self) -> PathBuf {
        self.home.join("plugins")
    }

    /// Themes directory.
    #[must_use]
    pub fn themes_dir(&self) -> PathBuf {
        self.home.join("themes")
    }

    /// Translations directory.
    #[must_use]
    pub fn translations_dir(&self) -> PathBuf {
        self.home.join("translations")
    }

    /// OS downloads directory, falling back to `<home>/Downloads`.
    #[must_use]
    pub fn default_download_dir(&self) -> PathBuf {
        dirs::download_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
            .unwrap_or_else(|| self.home.join("Downloads"))
    }

    /// Single-instance lock file path.
    #[must_use]
    pub fn lock_file(&self) -> PathBuf {
        self.home.join(Self::LOCK_FILE)
    }

    /// Creates the standard directory layout with 0700 permissions on Unix.
    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        for dir in [
            self.home.clone(),
            self.cfg_dir(),
            self.plugin_config_dir(),
            self.logs_dir(),
            self.tmp_dir(),
            self.cache_dir(),
            self.backups_dir(),
            self.plugins_dir(),
            self.themes_dir(),
            self.translations_dir(),
        ] {
            create_dir(&dir)?;
        }
        Ok(())
    }
}

fn create_dir(dir: &Path) -> Result<(), ConfigError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
