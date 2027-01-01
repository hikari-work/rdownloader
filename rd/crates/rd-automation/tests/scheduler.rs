use rd_automation::scheduler_math::{
    due_entries, first_delay_seconds, needs_run, ScheduleSpec, TimeType, Weekday,
};
use rd_core::{Clock, FixedClock};

fn spec(time_type: TimeType) -> ScheduleSpec {
    ScheduleSpec {
        time_type,
        ..ScheduleSpec::default()
    }
}

#[test]
fn onlyonce_within_30s_tolerance_both_sides() {
    let mut entry = spec(TimeType::OnlyOnce);
    entry.timestamp = 1_700_000_000;
    let before = FixedClock::new(1_700_000_000_000 - 29_999);
    assert!(needs_run(&entry, before.now_ms()));
    let too_early = FixedClock::new(1_700_000_000_000 - 30_000);
    assert!(!needs_run(&entry, too_early.now_ms()));
    let exact = FixedClock::new(1_700_000_000_000);
    assert!(needs_run(&entry, exact.now_ms()));
    let after = FixedClock::new(1_700_000_000_000 + 29_999);
    assert!(needs_run(&entry, after.now_ms()));
    let too_late = FixedClock::new(1_700_000_000_000 + 30_000);
    assert!(!needs_run(&entry, too_late.now_ms()));
    entry.enabled = false;
    assert!(!needs_run(&entry, exact.now_ms()));
}

#[test]
fn hourly_matches_timestamp_minute() {
    // 2023-11-14T22:13:20Z
    let base = 1_700_000_000_000i64;
    let mut entry = spec(TimeType::Hourly);
    entry.timestamp = 1_700_000_000; // minute 13
    let at_minute = FixedClock::new(base); // 22:13:20
    assert!(needs_run(&entry, at_minute.now_ms()));
    let clock = FixedClock::new(base);
    clock.advance_ms(20_000); // 22:13:40 still minute 13
    assert!(needs_run(&entry, clock.now_ms()));
    let other_minute = FixedClock::new(base + 60_000); // 22:14:20
    assert!(!needs_run(&entry, other_minute.now_ms()));
    entry.enabled = false;
    assert!(!needs_run(&entry, at_minute.now_ms()));
}

#[test]
fn specific_days_checks_weekday_hour_and_minute() {
    let now_ms = 1_700_000_000_000i64; // Tuesday 2023-11-14 22:13:20 UTC
    let mut entry = spec(TimeType::SpecificDays);
    entry.timestamp = 1_700_000_000;
    entry.selected_days = vec![Weekday::Tuesday];
    assert!(needs_run(&entry, now_ms));
    entry.selected_days = vec![Weekday::Monday];
    assert!(!needs_run(&entry, now_ms));
    entry.selected_days = vec![Weekday::Monday, Weekday::Tuesday];
    entry.timestamp = 1_700_000_000 - 3600; // 21:13
    assert!(!needs_run(&entry, now_ms));
    entry.timestamp = 1_700_000_000 - 60; // 22:12
    assert!(!needs_run(&entry, now_ms));
    entry.timestamp = 1_700_000_000 + 30; // still 22:13
    assert!(needs_run(&entry, now_ms));
    entry.enabled = false;
    assert!(!needs_run(&entry, now_ms));
}

#[test]
fn choose_interval_uses_modulo_and_guards_zero() {
    let start_sec = 1_700_000_000i64;
    let start_min = start_sec / 60;
    let mut entry = spec(TimeType::ChooseInterval);
    entry.timestamp = start_sec;
    entry.interval_hour = 0;
    entry.interval_minute = 5;
    let due_ms = (start_min + 10) * 60_000 + 500;
    let clock = FixedClock::new(due_ms);
    assert!(needs_run(&entry, clock.now_ms()));
    assert!(!needs_run(&entry, (start_min + 11) * 60_000));
    entry.interval_hour = 1;
    entry.interval_minute = 5;
    assert!(needs_run(&entry, (start_min + 65) * 60_000));
    assert!(!needs_run(&entry, (start_min + 66) * 60_000));

    let mut zero = spec(TimeType::ChooseInterval);
    zero.timestamp = start_sec;
    assert!(!needs_run(&zero, due_ms));
    let mut negative = zero;
    negative.interval_minute = -5;
    assert!(!needs_run(&negative, due_ms));
    entry.enabled = false;
    assert!(!needs_run(&entry, due_ms));
}

#[test]
fn due_entries_fires_once_per_tick_and_ignores_disabled() {
    let now_ms = 1_700_000_000_000i64;
    let only = ScheduleSpec {
        time_type: TimeType::OnlyOnce,
        timestamp: 1_700_000_000,
        ..ScheduleSpec::default()
    };
    let disabled = ScheduleSpec {
        enabled: false,
        time_type: TimeType::OnlyOnce,
        timestamp: 1_700_000_000,
        ..ScheduleSpec::default()
    };
    let later = ScheduleSpec {
        time_type: TimeType::OnlyOnce,
        timestamp: 1_700_000_100,
        ..ScheduleSpec::default()
    };
    let entries = vec![only.clone(), disabled, later, only];
    let first_tick = due_entries(&entries, now_ms);
    assert_eq!(first_tick, vec![0, 3]);
    // Repeating the same tick returns the same due set; a new tick after the window fires nothing.
    assert_eq!(due_entries(&entries, now_ms), vec![0, 3]);
    assert!(due_entries(&entries, now_ms + 30_000).is_empty());
}

#[test]
fn first_delay_aligns_to_second_zero() {
    let clock = FixedClock::new(1_700_000_000_000); // second 20
    assert_eq!(first_delay_seconds(clock.now_ms()), 40);
    let aligned = FixedClock::new(1_700_000_040_000); // second 40? 1_700_000_040 mod 60 = 40? compute below
    let base = 1_700_000_040_000i64;
    let sec = (base / 1000) % 60;
    assert_eq!(first_delay_seconds(base), 60 - sec as u64);
    assert_eq!(first_delay_seconds(1_700_000_040_000 - sec * 1000), 60);
    assert_eq!(first_delay_seconds(1_700_000_000_000 + 39_000), 1);
    let _ = aligned;
}
