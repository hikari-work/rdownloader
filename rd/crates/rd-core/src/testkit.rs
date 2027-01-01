//! Test support exposed behind the `testkit` feature (testing doc §2).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tempfile::TempDir;

pub use crate::clock::FixedClock;
pub use crate::ids::SeqIdGen;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Isolated `<home>` directory with the documented layout.
pub struct TempHome {
    dir: TempDir,
}

impl TempHome {
    pub fn new() -> std::io::Result<Self> {
        let suffix = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = tempfile::Builder::new()
            .prefix(&format!("rd-home-{suffix}-"))
            .tempdir()?;
        let home = Self { dir };
        for sub in [
            "cfg",
            "cfg/plugins",
            "plugins",
            "logs",
            "tmp",
            "cache",
            "backups",
            "themes",
            "translations",
        ] {
            std::fs::create_dir_all(home.root().join(sub))?;
        }
        Ok(home)
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.root().join(rel)
    }

    pub fn cfg_dir(&self) -> PathBuf {
        self.root().join("cfg")
    }

    pub fn state_db(&self) -> PathBuf {
        self.root().join("state.db")
    }

    pub fn write(
        &self,
        rel: impl AsRef<Path>,
        bytes: impl AsRef<[u8]>,
    ) -> std::io::Result<PathBuf> {
        let p = self.path(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&p, bytes)?;
        Ok(p)
    }
}

impl Default for TempHome {
    fn default() -> Self {
        Self::new().expect("create TempHome")
    }
}
