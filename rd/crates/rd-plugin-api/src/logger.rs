//! Per-plugin ring-buffer logger with byte cap and secret redaction.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Severity of a plugin log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginLogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl fmt::Display for PluginLogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        })
    }
}

/// One redacted log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLogEntry {
    pub level: PluginLogLevel,
    pub message: String,
}

struct LoggerInner {
    cap_bytes: usize,
    bytes: usize,
    entries: VecDeque<PluginLogEntry>,
}

/// Cloneable handle to a shared per-plugin log buffer.
#[derive(Clone)]
pub struct PluginLogger {
    inner: Arc<Mutex<LoggerInner>>,
}

impl Default for PluginLogger {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAP_BYTES)
    }
}

impl fmt::Debug for PluginLogger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.lock().expect("plugin logger lock poisoned");
        f.debug_struct("PluginLogger")
            .field("cap_bytes", &inner.cap_bytes)
            .field("bytes", &inner.bytes)
            .field("entries", &inner.entries.len())
            .finish()
    }
}

impl PluginLogger {
    /// Default invocations cap (64 KiB).
    pub const DEFAULT_CAP_BYTES: usize = 64 * 1024;
    /// Hard maximum per plugin (1 MiB).
    pub const MAX_CAP_BYTES: usize = 1024 * 1024;

    /// Create a buffer capped at `cap_bytes` (clamped to [`Self::MAX_CAP_BYTES`]).
    pub fn new(cap_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LoggerInner {
                cap_bytes: cap_bytes.min(Self::MAX_CAP_BYTES),
                bytes: 0,
                entries: VecDeque::new(),
            })),
        }
    }

    /// Append a redacted entry, evicting oldest entries past the cap.
    pub fn log(&self, level: PluginLogLevel, message: impl AsRef<str>) {
        let redacted = rd_security::redact(message.as_ref());
        let entry = PluginLogEntry {
            level,
            message: redacted,
        };
        let mut inner = self.inner.lock().expect("plugin logger lock poisoned");
        if inner.cap_bytes == 0 {
            return;
        }
        let mut entry = entry;
        if entry.message.len() > inner.cap_bytes {
            let cut = floor_char_boundary(&entry.message, inner.cap_bytes);
            entry.message.truncate(cut);
        }
        let entry_bytes = entry.message.len();
        inner.bytes += entry_bytes;
        inner.entries.push_back(entry);
        while inner.bytes > inner.cap_bytes {
            let Some(front) = inner.entries.pop_front() else {
                inner.bytes = 0;
                break;
            };
            inner.bytes = inner.bytes.saturating_sub(front.message.len());
        }
    }

    /// Log a debug message.
    pub fn debug(&self, message: impl AsRef<str>) {
        self.log(PluginLogLevel::Debug, message);
    }

    /// Log an info message.
    pub fn info(&self, message: impl AsRef<str>) {
        self.log(PluginLogLevel::Info, message);
    }

    /// Log a warning.
    pub fn warn(&self, message: impl AsRef<str>) {
        self.log(PluginLogLevel::Warn, message);
    }

    /// Log an error.
    pub fn error(&self, message: impl AsRef<str>) {
        self.log(PluginLogLevel::Error, message);
    }

    /// Snapshot of buffered entries oldest first.
    pub fn entries(&self) -> Vec<PluginLogEntry> {
        self.inner
            .lock()
            .expect("plugin logger lock poisoned")
            .entries
            .iter()
            .cloned()
            .collect()
    }

    /// Buffered entries as `"level message"` lines.
    pub fn text(&self) -> String {
        self.entries()
            .into_iter()
            .map(|entry| format!("{} {}", entry.level, entry.message))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Drop all entries.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().expect("plugin logger lock poisoned");
        inner.entries.clear();
        inner.bytes = 0;
    }

    /// Number of buffered entries.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("plugin logger lock poisoned")
            .entries
            .len()
    }

    /// True when no entries are buffered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes currently held in the buffer.
    pub fn bytes(&self) -> usize {
        self.inner
            .lock()
            .expect("plugin logger lock poisoned")
            .bytes
    }

    /// Configured cap in bytes.
    pub fn cap_bytes(&self) -> usize {
        self.inner
            .lock()
            .expect("plugin logger lock poisoned")
            .cap_bytes
    }
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_respects_byte_cap() {
        let logger = PluginLogger::new(20);
        logger.info("12345678");
        logger.info("abcdefgh");
        assert_eq!(logger.len(), 2);
        assert_eq!(logger.bytes(), 16);
        logger.info("xyz");
        assert_eq!(logger.len(), 3);
        logger.info("1234567890");
        assert_eq!(logger.len(), 2, "oldest entries evicted to fit cap");
        assert_eq!(logger.bytes(), 13);
        let messages: Vec<_> = logger.entries().into_iter().map(|e| e.message).collect();
        assert_eq!(messages, vec!["xyz".to_string(), "1234567890".to_string()]);
        logger.info("a single entry longer than the cap gets truncated");
        assert!(logger.bytes() <= 20, "bytes={}", logger.bytes());
        assert_eq!(logger.len(), 1);
    }

    #[test]
    fn log_messages_are_redacted() {
        let logger = PluginLogger::new(PluginLogger::DEFAULT_CAP_BYTES);
        logger.warn(
            "GET https://user:pass@example.com/file?token=secret123 Authorization: Bearer abc",
        );
        let text = logger.text();
        assert!(text.contains("[redacted]"), "{text}");
        assert!(!text.contains("secret123"), "{text}");
        assert!(!text.contains("abc"), "{text}");
    }
}
