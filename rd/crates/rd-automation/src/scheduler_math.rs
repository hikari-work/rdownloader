//! Pure scheduler trigger math (docs 13 §5.2, TC A04).

use std::fmt;
use std::str::FromStr;

use chrono::{Datelike, TimeZone, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn default_true() -> bool {
    true
}

/// Scheduler trigger type (`Schedule.TimeType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimeType {
    #[default]
    OnlyOnce,
    Hourly,
    SpecificDays,
    ChooseInterval,
}

/// Weekday name used by `SPECIFICDAYS` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Weekday {
    /// Parses a weekday name case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "MONDAY" | "MON" => Some(Self::Monday),
            "TUESDAY" | "TUE" => Some(Self::Tuesday),
            "WEDNESDAY" | "WED" => Some(Self::Wednesday),
            "THURSDAY" | "THU" => Some(Self::Thursday),
            "FRIDAY" | "FRI" => Some(Self::Friday),
            "SATURDAY" | "SAT" => Some(Self::Saturday),
            "SUNDAY" | "SUN" => Some(Self::Sunday),
            _ => None,
        }
    }

    /// SCREAMING_SNAKE_CASE name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monday => "MONDAY",
            Self::Tuesday => "TUESDAY",
            Self::Wednesday => "WEDNESDAY",
            Self::Thursday => "THURSDAY",
            Self::Friday => "FRIDAY",
            Self::Saturday => "SATURDAY",
            Self::Sunday => "SUNDAY",
        }
    }

    fn from_chrono(day: chrono::Weekday) -> Self {
        match day {
            chrono::Weekday::Mon => Self::Monday,
            chrono::Weekday::Tue => Self::Tuesday,
            chrono::Weekday::Wed => Self::Wednesday,
            chrono::Weekday::Thu => Self::Thursday,
            chrono::Weekday::Fri => Self::Friday,
            chrono::Weekday::Sat => Self::Saturday,
            chrono::Weekday::Sun => Self::Sunday,
        }
    }
}

impl Serialize for Weekday {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Weekday {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| serde::de::Error::custom(format!("unknown weekday: {raw}")))
    }
}

impl fmt::Display for Weekday {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Weekday {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| format!("unknown weekday: {s}"))
    }
}

/// Trigger data needed by [`needs_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub time_type: TimeType,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub interval_minute: i32,
    #[serde(default)]
    pub interval_hour: i32,
    #[serde(default)]
    pub selected_days: Vec<Weekday>,
}

impl Default for ScheduleSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            time_type: TimeType::OnlyOnce,
            timestamp: 0,
            interval_minute: 0,
            interval_hour: 0,
            selected_days: Vec::new(),
        }
    }
}

/// Returns true when an entry is due at `now_ms` (epoch milliseconds, UTC).
#[must_use]
pub fn needs_run(entry: &ScheduleSpec, now_ms: i64) -> bool {
    if !entry.enabled {
        return false;
    }
    let Some(now) = Utc.timestamp_millis_opt(now_ms).single() else {
        return false;
    };
    match entry.time_type {
        TimeType::OnlyOnce => {
            let target = i128::from(entry.timestamp) * 1000;
            (target - i128::from(now_ms)).abs() < 30_000
        }
        TimeType::Hourly => {
            let Some(event) = Utc.timestamp_opt(entry.timestamp, 0).single() else {
                return false;
            };
            let target_minute = event.minute();
            if now.minute() != target_minute {
                return false;
            }
            let Some(candidate) = now.with_minute(target_minute) else {
                return false;
            };
            let diff = (candidate.timestamp_millis() - now_ms).abs();
            diff < 29_999
        }
        TimeType::SpecificDays => {
            let Some(event) = Utc.timestamp_opt(entry.timestamp, 0).single() else {
                return false;
            };
            let day = Weekday::from_chrono(now.weekday());
            if !entry.selected_days.contains(&day) {
                return false;
            }
            event.hour() == now.hour() && event.minute() == now.minute()
        }
        TimeType::ChooseInterval => {
            let interval_min =
                i64::from(entry.interval_hour) * 60 + i64::from(entry.interval_minute);
            if interval_min <= 0 {
                tracing::warn!(
                    hour = entry.interval_hour,
                    minute = entry.interval_minute,
                    "scheduler CHOOSEINTERVAL entry has non-positive interval; treated as disabled"
                );
                return false;
            }
            let now_min = now_ms.div_euclid(60_000);
            let start_min = entry.timestamp.div_euclid(60);
            (now_min - start_min) % interval_min == 0
        }
    }
}

/// Indices of entries due at `now_ms`; each entry fires at most once per tick.
#[must_use]
pub fn due_entries(entries: &[ScheduleSpec], now_ms: i64) -> Vec<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| needs_run(entry, now_ms))
        .map(|(idx, _)| idx)
        .collect()
}

/// Initial delay in seconds for the 60 s tick aligned to second 0 (`60 - second`).
#[must_use]
pub fn first_delay_seconds(now_ms: i64) -> u64 {
    match Utc.timestamp_millis_opt(now_ms).single() {
        Some(now) => u64::from(60u32.saturating_sub(now.second())),
        None => 60,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rd_core::{Clock, FixedClock};

    fn spec(time_type: TimeType) -> ScheduleSpec {
        ScheduleSpec {
            time_type,
            ..ScheduleSpec::default()
        }
    }

    #[test]
    fn onlyonce_uses_30s_tolerance_and_respects_disabled() {
        let clock = FixedClock::new(1_700_000_000_000);
        let mut entry = spec(TimeType::OnlyOnce);
        entry.timestamp = 1_700_000_000;
        assert!(needs_run(&entry, clock.now_ms()));
        clock.advance_ms(29_999);
        assert!(needs_run(&entry, clock.now_ms()));
        clock.advance_ms(1);
        assert!(!needs_run(&entry, clock.now_ms()));
        let earlier = FixedClock::new(1_700_000_000_000);
        entry.enabled = false;
        assert!(!needs_run(&entry, earlier.now_ms()));
    }
}
