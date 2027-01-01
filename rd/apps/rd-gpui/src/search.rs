//! Search field model: categories, text/regex/wildcard matching, debounce,
//! history popup, inline prefix completion and keyboard handling (doc 16 §6.4).

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Maximum number of rows shown in the search history popup.
pub const SEARCH_POPUP_MAX_ROWS: usize = 10;
/// Default debounce delay before a search query is applied.
pub const DEFAULT_DEBOUNCE_MS: i64 = 150;
/// Lower bound of the configurable debounce range (ms).
pub const MIN_DEBOUNCE_MS: i64 = 150;
/// Upper bound of the configurable debounce range (ms).
pub const MAX_DEBOUNCE_MS: i64 = 2000;
/// Default search history capacity (doc 16 §6.4).
pub const DEFAULT_HISTORY_MAX_LEN: usize = 25;

/// Searchable field categories (doc 16 §3.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchCategory {
    /// Link or package filename.
    #[default]
    Filename,
    /// Full path (download folder plus filename).
    Filepath,
    /// Hoster name.
    Hoster,
    /// Package name.
    Package,
    /// Link comment.
    Comment,
    /// Package comment.
    CommentPackage,
    /// Derived plugin/status text.
    Status,
}

impl SearchCategory {
    /// All categories in legacy dropdown order.
    pub const ALL: [SearchCategory; 7] = [
        Self::Filename,
        Self::Filepath,
        Self::Hoster,
        Self::Package,
        Self::Comment,
        Self::CommentPackage,
        Self::Status,
    ];

    /// `rd-i18n` key for the category label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Filename => "search.category.filename",
            Self::Filepath => "search.category.filepath",
            Self::Hoster => "search.category.hoster",
            Self::Package => "search.category.package",
            Self::Comment => "search.category.comment",
            Self::CommentPackage => "search.category.comment_package",
            Self::Status => "search.category.status",
        }
    }
}

/// How the search text is interpreted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Case-insensitive substring.
    #[default]
    Plain,
    /// Regular expression, case-insensitive; invalid patterns are rejected.
    Regex,
    /// `*` and `?` glob matched against the whole field.
    Wildcard,
}

impl MatchMode {
    /// `rd-i18n` key for the mode label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Plain => "search.mode.plain",
            Self::Regex => "search.mode.regex",
            Self::Wildcard => "search.mode.wildcard",
        }
    }
}

/// Error produced while compiling a search query.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SearchError {
    /// Regular expression did not compile; callers keep the previous results.
    #[error("invalid search pattern: {0}")]
    InvalidPattern(String),
}

/// A compiled search matcher.
#[derive(Debug, Clone)]
pub enum SearchMatcher {
    /// ASCII/Unicode lowercased substring.
    Substring(String),
    /// Compiled regular expression.
    Regex(Regex),
}

impl SearchMatcher {
    /// True when `haystack` matches.
    pub fn is_match(&self, haystack: &str) -> bool {
        match self {
            Self::Substring(needle) => contains_case_insensitive(haystack, needle),
            Self::Regex(re) => re.is_match(haystack),
        }
    }
}

/// Search query as entered in a search field.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SearchQuery {
    /// Field category to search.
    pub category: SearchCategory,
    /// Interpretation of the text.
    pub mode: MatchMode,
    /// Raw user text.
    pub text: String,
}

impl SearchQuery {
    /// True when there is no effective search text.
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }

    /// Compiles the query; empty queries compile to `Ok(None)`, invalid regex
    /// patterns to `Err(SearchError::InvalidPattern)`.
    pub fn compile(&self) -> Result<Option<SearchMatcher>, SearchError> {
        if self.is_empty() {
            return Ok(None);
        }
        match self.mode {
            MatchMode::Plain => Ok(Some(SearchMatcher::Substring(self.text.to_lowercase()))),
            MatchMode::Regex => Regex::new(&format!("(?i){}", self.text))
                .map(|re| Some(SearchMatcher::Regex(re)))
                .map_err(|e| SearchError::InvalidPattern(e.to_string())),
            MatchMode::Wildcard => {
                let pattern = wildcard_to_regex(&self.text);
                Regex::new(&format!("(?i)^{pattern}$"))
                    .map(|re| Some(SearchMatcher::Regex(re)))
                    .map_err(|e| SearchError::InvalidPattern(e.to_string()))
            }
        }
    }
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let needle = needle_lower.as_bytes();
    if needle.is_ascii() {
        let hay = haystack.as_bytes();
        if needle.len() > hay.len() {
            return false;
        }
        // ASCII fast path avoids allocating a lowercased copy per row.
        hay.windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    } else {
        haystack.to_lowercase().contains(needle_lower)
    }
}

fn wildcard_to_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2);
    for ch in pattern.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out
}

/// Persisted search history, newest first, case-insensitively deduplicated.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchHistory {
    entries: Vec<String>,
    max_len: usize,
}

impl SearchHistory {
    /// Creates a history with capacity `max_len` (0 disables recording).
    pub fn new(max_len: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_len: max_len.min(250),
        }
    }

    /// Capacity used for new entries.
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// Entries newest first.
    pub fn entries(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(String::as_str)
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no entry is stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds `text` as the newest entry. Returns true when the history changed.
    pub fn add(&mut self, text: &str) -> bool {
        let text = text.trim();
        if text.is_empty() || self.max_len == 0 {
            return false;
        }
        let key = text.to_lowercase();
        self.entries.retain(|e| e.to_lowercase() != key);
        self.entries.insert(0, text.to_owned());
        self.entries.truncate(self.max_len);
        true
    }

    /// Removes the entry at `index`, returning it.
    pub fn remove(&mut self, index: usize) -> Option<String> {
        if index < self.entries.len() {
            Some(self.entries.remove(index))
        } else {
            None
        }
    }

    /// Suggestion rows for the popup: contains match, newest first, entry equal
    /// to `text` excluded, empty text lists all entries, capped at `max_rows`.
    pub fn suggestions(&self, text: &str, max_rows: usize) -> Vec<&str> {
        let needle = text.trim().to_lowercase();
        let mut out = Vec::new();
        for entry in &self.entries {
            let lower = entry.to_lowercase();
            if !needle.is_empty() && lower == needle {
                continue;
            }
            if needle.is_empty() || lower.contains(&needle) {
                out.push(entry.as_str());
                if out.len() >= max_rows {
                    break;
                }
            }
        }
        out
    }

    /// Inline prefix completion: newest entry whose lowercased text starts with
    /// the typed text; returns the suffix to append, preserving the typed
    /// spelling. Returns `None` when there is no match or `text` is empty.
    pub fn completion_suffix(&self, text: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let lower = text.to_lowercase();
        for entry in &self.entries {
            if entry.to_lowercase().starts_with(&lower) && entry.len() > text.len() {
                if entry.is_char_boundary(text.len()) {
                    return Some(entry[text.len()..].to_owned());
                }
                return Some(entry.chars().skip(text.chars().count()).collect());
            }
        }
        None
    }

    /// Serializes the history as a JSON array value for `gui.search_history`.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::Value::Array(
            self.entries
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        )
    }

    /// Restores a history from the `gui.search_history` value, capped at `max_len`.
    pub fn from_value(value: &serde_json::Value, max_len: usize) -> Self {
        let entries: Vec<&str> = value
            .as_array()
            .map(|items| items.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let mut history = Self::new(max_len);
        for entry in entries.into_iter().rev() {
            history.add(entry);
        }
        history
    }

    /// Serializes the history as a JSON array string for `cfg/gui.json`.
    pub fn to_json(&self) -> String {
        self.to_value().to_string()
    }

    /// Restores a history from a JSON array, capped at `max_len`.
    pub fn from_json(json: &str, max_len: usize) -> Self {
        match serde_json::from_str::<serde_json::Value>(json) {
            Ok(value) => Self::from_value(&value, max_len),
            Err(_) => Self::new(max_len),
        }
    }
}

/// Direction the history popup opens, fixed per field.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum PopupDirection {
    /// Bottom search fields open upward.
    #[default]
    Up,
    /// Top and dialog search fields open downward.
    Down,
}

/// Keys handled by the search field model.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SearchKey {
    /// Move selection toward the previous visual row.
    Up,
    /// Move selection toward the next visual row.
    Down,
    /// Accept completion/history entry or apply the typed text.
    Enter,
    /// Close popup/completion, then clear.
    Escape,
    /// Remove the selected history entry, otherwise delete a character.
    Delete,
}

/// Result of handling a search field key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchOutcome {
    /// Key consumed without a state-visible effect.
    None,
    /// Popup opened or selection moved.
    PopupUpdated,
    /// Popup closed.
    PopupClosed,
    /// Inline completion was cleared.
    CompletionCleared,
    /// Text changed; caller should apply the debounced query later.
    TextChanged,
    /// Field cleared; the empty query applies immediately.
    Cleared(SearchQuery),
    /// Query should be applied now (Enter or accepted history entry).
    QueryApplied(SearchQuery),
    /// A history entry was removed (popup refreshed).
    HistoryRemoved,
}

/// Callback invoked when the search history changes (persistence hook).
pub type HistoryHook = Box<dyn FnMut(&SearchHistory)>;

/// Search field view-model shared by Downloads, Linkgrabber and settings search.
pub struct SearchField {
    category: SearchCategory,
    mode: MatchMode,
    direction: PopupDirection,
    text: String,
    completion: String,
    debounce_ms: i64,
    deadline_ms: Option<i64>,
    dirty: bool,
    popup_open: bool,
    popup_selected: Option<usize>,
    history: SearchHistory,
    history_hook: Option<HistoryHook>,
}

impl std::fmt::Debug for SearchField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchField")
            .field("category", &self.category)
            .field("mode", &self.mode)
            .field("direction", &self.direction)
            .field("text", &self.text)
            .field("debounce_ms", &self.debounce_ms)
            .field("history_len", &self.history.len())
            .finish()
    }
}

impl SearchField {
    /// Creates an empty field opening in `direction`.
    pub fn new(direction: PopupDirection) -> Self {
        Self {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            direction,
            text: String::new(),
            completion: String::new(),
            debounce_ms: DEFAULT_DEBOUNCE_MS,
            deadline_ms: None,
            dirty: false,
            popup_open: false,
            popup_selected: None,
            history: SearchHistory::new(DEFAULT_HISTORY_MAX_LEN),
            history_hook: None,
        }
    }

    /// Sets the history capacity; excess entries are dropped.
    pub fn set_history_capacity(&mut self, max_len: usize) {
        let cap = max_len.min(250);
        self.history.max_len = cap;
        self.history.entries.truncate(cap);
    }

    /// Replaces the history (e.g. after loading `gui.search_history`).
    pub fn set_history(&mut self, history: SearchHistory) {
        self.history = history;
    }

    /// Current history serialized for the `gui.search_history` config value.
    pub fn history_value(&self) -> serde_json::Value {
        self.history.to_value()
    }

    /// Installs a callback invoked whenever the history changes (persistence hook).
    pub fn set_history_hook(&mut self, hook: HistoryHook) {
        self.history_hook = Some(hook);
    }

    /// Current typed text (inline completion is not part of the text until accepted).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Pending inline completion suffix shown after the caret.
    pub fn completion(&self) -> &str {
        &self.completion
    }

    /// Active category.
    pub fn category(&self) -> SearchCategory {
        self.category
    }

    /// Active match mode.
    pub fn mode(&self) -> MatchMode {
        self.mode
    }

    /// Popup direction.
    pub fn direction(&self) -> PopupDirection {
        self.direction
    }

    /// Debounce delay in milliseconds (clamped 150..=2000).
    pub fn debounce_ms(&self) -> i64 {
        self.debounce_ms
    }

    /// Sets the debounce delay, clamped to the legacy range.
    pub fn set_debounce_ms(&mut self, ms: i64) {
        self.debounce_ms = ms.clamp(MIN_DEBOUNCE_MS, MAX_DEBOUNCE_MS);
    }

    /// True when the history popup is open.
    pub fn popup_open(&self) -> bool {
        self.popup_open
    }

    /// Selected suggestion index (newest first), if any.
    pub fn popup_selected(&self) -> Option<usize> {
        self.popup_selected
    }

    /// History store.
    pub fn history(&self) -> &SearchHistory {
        &self.history
    }

    /// Current query representation.
    pub fn query(&self) -> SearchQuery {
        SearchQuery {
            category: self.category,
            mode: self.mode,
            text: self.text.clone(),
        }
    }

    /// Suggestion rows for the popup, newest first, max 10.
    pub fn suggestions(&self) -> Vec<&str> {
        self.history.suggestions(&self.text, SEARCH_POPUP_MAX_ROWS)
    }

    /// Popup rows in top-to-bottom visual order for the fixed field direction.
    /// Upward fields put the oldest row at the top and the newest at the
    /// bottom; downward fields keep newest at the top.
    pub fn popup_rows(&self) -> Vec<&str> {
        let mut rows = self.suggestions();
        if self.direction == PopupDirection::Up {
            rows.reverse();
        }
        rows
    }

    /// Replaces the text as typed by the user and schedules the debounce.
    pub fn set_text(&mut self, text: impl Into<String>, now_ms: i64) {
        self.text = text.into();
        self.completion = self
            .history
            .completion_suffix(&self.text)
            .unwrap_or_default();
        self.popup_open = false;
        self.popup_selected = None;
        self.schedule(now_ms + self.debounce_ms);
    }

    /// Deletes the last character; inline completion is skipped after deletion.
    pub fn delete_back(&mut self, now_ms: i64) {
        self.text.pop();
        self.completion.clear();
        self.popup_open = false;
        self.popup_selected = None;
        self.schedule(now_ms + self.debounce_ms);
    }

    fn schedule(&mut self, deadline_ms: i64) {
        self.dirty = true;
        self.deadline_ms = Some(deadline_ms);
    }

    /// Changes the search category; the query applies at the next due check.
    pub fn set_category(&mut self, category: SearchCategory, now_ms: i64) {
        self.category = category;
        self.schedule(now_ms);
    }

    /// Changes the match mode; the query applies at the next due check.
    pub fn set_mode(&mut self, mode: MatchMode, now_ms: i64) {
        self.mode = mode;
        self.schedule(now_ms);
    }

    /// Returns the query when the debounce deadline has elapsed.
    pub fn due_query(&mut self, now_ms: i64) -> Option<SearchQuery> {
        if self.dirty && self.deadline_ms.is_some_and(|d| now_ms >= d) {
            self.dirty = false;
            self.deadline_ms = None;
            Some(self.query())
        } else {
            None
        }
    }

    /// Deadline in milliseconds when the pending query becomes due.
    pub fn next_deadline_ms(&self) -> Option<i64> {
        if self.dirty {
            self.deadline_ms
        } else {
            None
        }
    }

    /// Clears the text and applies the empty query immediately.
    pub fn clear(&mut self, now_ms: i64) -> SearchQuery {
        self.text.clear();
        self.completion.clear();
        self.popup_open = false;
        self.popup_selected = None;
        self.dirty = false;
        self.deadline_ms = None;
        let query = self.query();
        let _ = now_ms;
        query
    }

    /// Applies a suggestion entry by index, adding it to the history.
    pub fn choose_suggestion(&mut self, index: usize, now_ms: i64) -> Option<SearchQuery> {
        let entry = self.suggestions().get(index).map(|s| (*s).to_owned())?;
        self.text = entry;
        self.completion.clear();
        self.popup_open = false;
        self.popup_selected = None;
        self.add_history();
        self.dirty = true;
        self.deadline_ms = Some(now_ms);
        Some(self.query())
    }

    /// Removes one history suggestion through the [`SearchKey::Delete`] path
    /// without applying or changing the current query.
    pub fn remove_suggestion(&mut self, suggestion: &str, now_ms: i64) -> SearchOutcome {
        let Some(index) = self
            .suggestions()
            .iter()
            .position(|entry| *entry == suggestion)
        else {
            return SearchOutcome::None;
        };
        self.popup_open = true;
        self.popup_selected = Some(index);
        self.handle_key(SearchKey::Delete, now_ms)
    }

    /// Accepts the pending inline completion, keeping the typed spelling as prefix.
    pub fn accept_completion(&mut self, now_ms: i64) -> bool {
        if self.completion.is_empty() {
            return false;
        }
        self.text.push_str(&self.completion);
        self.completion.clear();
        self.schedule(now_ms + self.debounce_ms);
        true
    }

    /// Handles permanent focus loss: closes the popup and records the typed text.
    /// Temporary window switches do not call this.
    pub fn focus_lost(&mut self, permanent: bool) {
        if !permanent {
            return;
        }
        self.completion.clear();
        self.popup_open = false;
        self.popup_selected = None;
        self.add_history();
    }

    fn add_history(&mut self) {
        let changed = self.history.add(&self.text);
        if changed {
            if let Some(hook) = self.history_hook.as_mut() {
                hook(&self.history);
            }
        }
    }

    fn move_selection(&mut self, older: isize) {
        let len = self.suggestions().len();
        if len == 0 {
            self.popup_selected = None;
            return;
        }
        let next = match self.popup_selected {
            None => 0,
            Some(mut i) => {
                let step = older;
                if step >= 0 {
                    i += 1;
                    if i >= len {
                        self.popup_selected = None;
                        return;
                    }
                } else if i == 0 {
                    self.popup_selected = None;
                    return;
                } else {
                    i -= 1;
                }
                i
            }
        };
        self.popup_selected = Some(next);
    }

    /// Handles a search field key per doc 16 §6.4.
    pub fn handle_key(&mut self, key: SearchKey, now_ms: i64) -> SearchOutcome {
        match key {
            SearchKey::Up | SearchKey::Down => {
                if !self.popup_open {
                    self.popup_open = true;
                    self.popup_selected = if self.suggestions().is_empty() {
                        None
                    } else {
                        Some(0)
                    };
                } else {
                    let older = match (self.direction, key) {
                        (PopupDirection::Up, SearchKey::Up) => 1,
                        (PopupDirection::Up, SearchKey::Down) => -1,
                        (PopupDirection::Down, SearchKey::Down) => 1,
                        (PopupDirection::Down, SearchKey::Up) => -1,
                        _ => 0,
                    };
                    self.move_selection(older);
                }
                SearchOutcome::PopupUpdated
            }
            SearchKey::Enter => {
                if self.popup_open {
                    if let Some(selected) = self.popup_selected {
                        if let Some(entry) =
                            self.suggestions().get(selected).map(|s| (*s).to_owned())
                        {
                            self.text = entry;
                            self.completion.clear();
                            self.popup_open = false;
                            self.popup_selected = None;
                            self.add_history();
                            let query = self.query();
                            return SearchOutcome::QueryApplied(query);
                        }
                    }
                }
                if self.completion.is_empty() {
                    self.add_history();
                    self.popup_open = false;
                    self.popup_selected = None;
                    self.dirty = false;
                    self.deadline_ms = None;
                    SearchOutcome::QueryApplied(self.query())
                } else {
                    self.accept_completion(now_ms);
                    SearchOutcome::TextChanged
                }
            }
            SearchKey::Escape => {
                if self.popup_open {
                    self.popup_open = false;
                    self.popup_selected = None;
                    SearchOutcome::PopupClosed
                } else if !self.completion.is_empty() {
                    self.completion.clear();
                    SearchOutcome::CompletionCleared
                } else if !self.text.is_empty() {
                    self.popup_open = false;
                    self.popup_selected = None;
                    self.text.clear();
                    self.dirty = false;
                    self.deadline_ms = None;
                    SearchOutcome::Cleared(self.query())
                } else {
                    SearchOutcome::None
                }
            }
            SearchKey::Delete => {
                if self.popup_open {
                    if let Some(selected) = self.popup_selected {
                        let entry = self.suggestions().get(selected).map(|s| (*s).to_owned());
                        if let Some(entry) = entry {
                            let idx = self
                                .history
                                .entries
                                .iter()
                                .position(|e| e.eq_ignore_ascii_case(&entry));
                            if let Some(idx) = idx {
                                self.history.remove(idx);
                                if let Some(hook) = self.history_hook.as_mut() {
                                    hook(&self.history);
                                }
                                let len = self.suggestions().len();
                                self.popup_selected = if len == 0 {
                                    None
                                } else if selected > 0 {
                                    Some((selected - 1).min(len - 1))
                                } else {
                                    Some(0)
                                };
                                return SearchOutcome::HistoryRemoved;
                            }
                        }
                        return SearchOutcome::None;
                    }
                }
                self.delete_back(now_ms);
                SearchOutcome::TextChanged
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_regex_and_wildcard_matching() {
        let plain = SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Plain,
            text: "Report".into(),
        };
        let m = plain.compile().unwrap().unwrap();
        assert!(m.is_match("annual_report.pdf"));
        assert!(!m.is_match("summary.pdf"));

        let regex = SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Regex,
            text: r"^file-\d+\.bin$".into(),
        };
        let m = regex.compile().unwrap().unwrap();
        assert!(m.is_match("file-42.bin"));
        assert!(!m.is_match("file-x.bin"));

        let bad = SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Regex,
            text: "(".into(),
        };
        assert!(matches!(bad.compile(), Err(SearchError::InvalidPattern(_))));

        let wild = SearchQuery {
            category: SearchCategory::Filename,
            mode: MatchMode::Wildcard,
            text: "*.mp4".into(),
        };
        let m = wild.compile().unwrap().unwrap();
        assert!(m.is_match("movie.MP4"));
        assert!(!m.is_match("movie.mkv"));

        let empty = SearchQuery::default();
        assert!(empty.compile().unwrap().is_none());
    }

    #[test]
    fn history_dedupe_order_remove_and_json() {
        let mut h = SearchHistory::new(4);
        assert!(h.add("alpha"));
        assert!(h.add("beta"));
        assert!(h.add("ALPHA"));
        let all: Vec<&str> = h.entries().collect();
        assert_eq!(all, vec!["ALPHA", "beta"]);
        assert!(h.add("gamma"));
        assert!(h.add("delta"));
        assert!(h.add("epsilon"));
        assert_eq!(h.len(), 4);
        assert_eq!(h.entries().next(), Some("epsilon"));
        assert_eq!(h.remove(1), Some("delta".to_owned()));
        let json = h.to_json();
        let restored = SearchHistory::from_json(&json, 10);
        assert_eq!(
            restored.entries().collect::<Vec<_>>(),
            h.entries().collect::<Vec<_>>()
        );
        let disabled = SearchHistory::new(0);
        let mut d = disabled;
        assert!(!d.add("x"));
        assert!(d.is_empty());
    }

    #[test]
    fn suggestions_and_prefix_completion() {
        let mut h = SearchHistory::new(25);
        h.add("report.pdf");
        h.add("report-2024");
        h.add("movie.mkv");
        let s = h.suggestions("rep", SEARCH_POPUP_MAX_ROWS);
        assert_eq!(s, vec!["report-2024", "report.pdf"]);
        assert!(h.suggestions("report.pdf", 10).is_empty());
        assert_eq!(h.suggestions("", 2).len(), 2);
        assert_eq!(h.suggestions("", SEARCH_POPUP_MAX_ROWS).len(), 3);
        // Newest prefix match wins; typed spelling is kept by the field.
        assert_eq!(h.completion_suffix("rep").as_deref(), Some("ort-2024"));
        assert_eq!(h.completion_suffix(""), None);
        assert_eq!(h.completion_suffix("zzz"), None);
    }

    #[test]
    fn suggestions_cap_at_popup_row_limit() {
        let mut history = SearchHistory::new(25);
        for i in 0..14 {
            history.add(&format!("term-{i:02}"));
        }
        let suggestions = history.suggestions("", SEARCH_POPUP_MAX_ROWS);
        assert_eq!(suggestions.len(), 10);
        assert_eq!(suggestions[0], "term-13");
        assert_eq!(suggestions[9], "term-04");
    }

    #[test]
    fn debounce_uses_injected_clock() {
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_text("abc", 1_000);
        assert!(field.due_query(1_149).is_none());
        let q = field.due_query(1_150).expect("due at 150ms");
        assert_eq!(q.text, "abc");
        assert!(field.due_query(1_200).is_none());
        field.set_text("abcd", 2_000);
        field.set_text("abcde", 2_050);
        assert!(field.due_query(2_199).is_none());
        assert_eq!(field.due_query(2_200).unwrap().text, "abcde");
        assert_eq!(field.next_deadline_ms(), None);
    }

    #[test]
    fn history_persistence_callback_fires_on_change() {
        use std::cell::RefCell;
        use std::rc::Rc;
        let saved = Rc::new(RefCell::new(Vec::new()));
        let sink = saved.clone();
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_history_hook(Box::new(move |h| {
            sink.borrow_mut().push(h.to_json());
        }));
        field.set_text("first", 0);
        let outcome = field.handle_key(SearchKey::Enter, 0);
        assert!(matches!(outcome, SearchOutcome::QueryApplied(_)));
        field.set_text("second", 10);
        field.handle_key(SearchKey::Enter, 10);
        assert_eq!(saved.borrow().len(), 2);
        field.focus_lost(false);
        assert_eq!(saved.borrow().len(), 2);
        field.set_text("third", 20);
        field.focus_lost(true);
        assert_eq!(saved.borrow().len(), 3);
        field.set_text("fourth", 30);
        field.handle_key(SearchKey::Enter, 30);
        assert_eq!(saved.borrow().len(), 4);
    }

    #[test]
    fn inline_completion_and_filtering_uses_typed_text() {
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_text("report.pdf", 0);
        field.handle_key(SearchKey::Enter, 0);
        field.set_text("rep", 10);
        assert_eq!(field.completion(), "ort.pdf");
        assert_eq!(field.text(), "rep");
        let q = field.due_query(10 + 150).unwrap();
        assert_eq!(q.text, "rep");
        let outcome = field.handle_key(SearchKey::Enter, 200);
        assert!(matches!(outcome, SearchOutcome::TextChanged));
        assert_eq!(field.text(), "report.pdf");
        assert!(field.completion().is_empty());
        // Deleting skips completion.
        field.delete_back(300);
        assert!(field.completion().is_empty());
        assert_eq!(field.text(), "report.pd");
    }

    #[test]
    fn keyboard_popup_navigation_and_delete() {
        let mut field = SearchField::new(PopupDirection::Up);
        for term in ["one", "two", "three"] {
            field.set_text(term, 0);
            field.handle_key(SearchKey::Enter, 0);
        }
        field.set_text("", 0);
        // Suggestions newest first: three, two, one.
        assert_eq!(field.suggestions(), vec!["three", "two", "one"]);
        assert_eq!(
            field.handle_key(SearchKey::Up, 1),
            SearchOutcome::PopupUpdated
        );
        assert!(field.popup_open());
        assert_eq!(field.popup_selected(), Some(0));
        field.handle_key(SearchKey::Up, 1);
        assert_eq!(field.popup_selected(), Some(1));
        field.handle_key(SearchKey::Up, 1);
        assert_eq!(field.popup_selected(), Some(2));
        field.handle_key(SearchKey::Up, 1);
        assert_eq!(field.popup_selected(), None);
        field.handle_key(SearchKey::Up, 1);
        assert_eq!(field.popup_selected(), Some(0));
        // Delete removes selected entry only and moves selection to neighbor.
        assert_eq!(
            field.handle_key(SearchKey::Delete, 1),
            SearchOutcome::HistoryRemoved
        );
        assert_eq!(field.suggestions(), vec!["two", "one"]);
        assert_eq!(field.popup_selected(), Some(0));
        // Escape closes popup first, then clears field.
        assert_eq!(
            field.handle_key(SearchKey::Escape, 1),
            SearchOutcome::PopupClosed
        );
        field.set_text("one", 10);
        assert_eq!(
            field.handle_key(SearchKey::Escape, 20),
            SearchOutcome::Cleared(field.query())
        );
        assert_eq!(field.text(), "");
        assert_eq!(field.handle_key(SearchKey::Escape, 20), SearchOutcome::None);
    }

    #[test]
    fn enter_accepts_selected_history_entry() {
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_text("alpha", 0);
        field.handle_key(SearchKey::Enter, 0);
        field.set_text("beta", 0);
        field.handle_key(SearchKey::Enter, 0);
        field.set_text("al", 0);
        field.handle_key(SearchKey::Up, 0);
        let outcome = field.handle_key(SearchKey::Enter, 5);
        assert_eq!(outcome, SearchOutcome::QueryApplied(field.query()));
        assert_eq!(field.text(), "alpha");
        assert!(!field.popup_open());
    }

    #[test]
    fn delete_without_popup_deletes_character() {
        let mut field = SearchField::new(PopupDirection::Down);
        field.set_text("abc", 0);
        let outcome = field.handle_key(SearchKey::Delete, 10);
        assert_eq!(outcome, SearchOutcome::TextChanged);
        assert_eq!(field.text(), "ab");
    }

    #[test]
    fn history_config_value_roundtrip_and_capacity_truncation() {
        let mut h = SearchHistory::new(25);
        for term in ["one", "two", "one"] {
            h.add(term);
        }
        let value = h.to_value();
        assert_eq!(value, serde_json::json!(["one", "two"]));
        let restored = SearchHistory::from_value(&value, 25);
        assert_eq!(restored.entries().collect::<Vec<_>>(), vec!["one", "two"]);
        // Invalid or non-array values fall back to an empty history.
        assert!(SearchHistory::from_value(&serde_json::json!({"x": 1}), 25).is_empty());
        assert!(SearchHistory::from_json("{", 25).is_empty());
        // Disabled history keeps nothing.
        assert!(SearchHistory::from_value(&value, 0).is_empty());
        // Shrinking capacity drops the oldest entries.
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_history(h);
        field.set_history_capacity(1);
        assert_eq!(field.history().entries().collect::<Vec<_>>(), vec!["one"]);
        assert_eq!(field.history_value(), serde_json::json!(["one"]));
    }

    #[test]
    fn temporary_focus_loss_keeps_state_and_permanent_loss_drops_completion() {
        let mut field = SearchField::new(PopupDirection::Up);
        field.set_text("report.pdf", 0);
        field.handle_key(SearchKey::Enter, 0);
        field.set_text("rep", 10);
        assert_eq!(field.completion(), "ort.pdf");
        field.focus_lost(false);
        assert_eq!(field.completion(), "ort.pdf");
        assert_eq!(field.history().len(), 1);
        field.focus_lost(true);
        assert!(field.completion().is_empty());
        assert_eq!(field.text(), "rep");
        let entries: Vec<&str> = field.history().entries().collect();
        assert_eq!(entries, vec!["rep", "report.pdf"]);
    }

    #[test]
    fn popup_rows_order_follows_fixed_direction() {
        let mut up = SearchField::new(PopupDirection::Up);
        for term in ["one", "two", "three"] {
            up.set_text(term, 0);
            up.handle_key(SearchKey::Enter, 0);
        }
        up.set_text("", 10);
        assert_eq!(up.popup_rows(), vec!["one", "two", "three"]);
        // First Down press in an upward popup opens it and selects newest.
        up.handle_key(SearchKey::Down, 20);
        assert!(up.popup_open());
        assert_eq!(up.popup_selected(), Some(0));
        let mut down = SearchField::new(PopupDirection::Down);
        for term in ["one", "two", "three"] {
            down.set_text(term, 0);
            down.handle_key(SearchKey::Enter, 0);
        }
        down.set_text("", 10);
        assert_eq!(down.popup_rows(), vec!["three", "two", "one"]);
        down.handle_key(SearchKey::Down, 20);
        assert_eq!(down.popup_selected(), Some(0));
        down.handle_key(SearchKey::Down, 20);
        assert_eq!(down.popup_selected(), Some(1));
        down.handle_key(SearchKey::Up, 20);
        assert_eq!(down.popup_selected(), Some(0));
        down.handle_key(SearchKey::Up, 20);
        assert_eq!(down.popup_selected(), None);
    }

    #[test]
    fn remove_suggestion_removes_entry_without_applying_query() {
        let mut field = SearchField::new(PopupDirection::Up);
        for term in ["one", "two"] {
            field.set_text(term, 0);
            field.handle_key(SearchKey::Enter, 0);
        }
        field.clear(10);
        assert_eq!(
            field.remove_suggestion("one", 20),
            SearchOutcome::HistoryRemoved
        );
        assert_eq!(field.history().entries().collect::<Vec<_>>(), vec!["two"]);
        assert_eq!(field.text(), "");
        assert!(
            field.due_query(20).is_none(),
            "removal must not apply a query"
        );
        assert_eq!(field.remove_suggestion("missing", 20), SearchOutcome::None);
    }
}
