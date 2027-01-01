//! Byte/speed/time formatting and parsing helpers. Pure functions, no I/O.

pub const KB: u64 = 1024;
pub const MB: u64 = 1024 * 1024;
pub const GB: u64 = 1024 * 1024 * 1024;

/// IEC-style compact size ("1.5 MiB"), matching UI/status-bar expectations.
pub fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return "Unknown".to_string();
    }
    let b = bytes as f64;
    if b < KB as f64 {
        return format!("{bytes} B");
    }
    if b < MB as f64 {
        return format!("{:.2} KiB", b / KB as f64);
    }
    if b < GB as f64 {
        return format!("{:.2} MiB", b / MB as f64);
    }
    format!("{:.2} GiB", b / GB as f64)
}

pub fn format_speed(bytes_per_sec: i64) -> String {
    if bytes_per_sec <= 0 {
        return "0 B/s".to_string();
    }
    format!("{}/s", format_bytes(bytes_per_sec))
}

/// Estimated remaining time; None when indeterminate.
pub fn format_eta(remaining_bytes: i64, bytes_per_sec: i64) -> Option<String> {
    if remaining_bytes <= 0 || bytes_per_sec <= 0 {
        return None;
    }
    let secs = (remaining_bytes as f64 / bytes_per_sec as f64).ceil() as u64;
    Some(format_duration(secs))
}

pub fn format_duration(total_secs: u64) -> String {
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Parses "500", "500KB", "500 KiB", "10MB", "1.5 GB" into bytes. Binary multiples.
pub fn parse_size(input: &str) -> Result<u64, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("empty size".into());
    }
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let value: f64 = num.parse().map_err(|_| format!("invalid number: {num}"))?;
    if !value.is_finite() || value < 0.0 {
        return Err("size must be finite and non-negative".into());
    }
    let mult: f64 = match unit.trim() {
        "" | "b" | "byte" | "bytes" => 1.0,
        "k" | "kb" | "kib" => KB as f64,
        "m" | "mb" | "mib" => MB as f64,
        "g" | "gb" | "gib" => GB as f64,
        other => return Err(format!("unknown unit: {other}")),
    };
    let bytes = value * mult;
    if bytes > u64::MAX as f64 {
        return Err("size too large".into());
    }
    Ok(bytes.round() as u64)
}

pub fn percent_loaded(loaded: i64, total: i64) -> Option<f32> {
    if total <= 0 {
        return None;
    }
    Some(((loaded.clamp(0, total) as f64 / total as f64) * 100.0) as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1536), "1.50 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
        assert_eq!(format_bytes(-1), "Unknown");
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("500 KB").unwrap(), 512_000);
        assert_eq!(parse_size("1.5 MiB").unwrap(), 1_572_864);
        assert!(parse_size("").is_err());
        assert!(parse_size("12XB").is_err());
        assert!(parse_size("-5MB").is_err());
    }

    #[test]
    fn eta_and_duration() {
        assert_eq!(format_duration(59), "59s");
        assert_eq!(format_duration(61), "1m 01s");
        assert_eq!(format_duration(3661), "1h 01m 01s");
        assert_eq!(format_eta(1000, 500), Some("2s".to_string()));
        assert_eq!(format_eta(1000, 0), None);
    }

    #[test]
    fn percent_helper() {
        assert_eq!(percent_loaded(50, 100), Some(50.0));
        assert_eq!(percent_loaded(0, -1), None);
    }
}
