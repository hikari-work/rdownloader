//! IP validation, parsing and history (doc 14 §7.1, doc 18 security).

use std::collections::VecDeque;
use std::net::Ipv4Addr;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// IP check failure causes (legacy `IPCheckException` hierarchy).
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum IpCheckError {
    #[error("invalid ip check pattern: {0}")]
    InvalidPattern(String),
    #[error("invalid ip range: {0}")]
    InvalidRange(Ipv4Addr),
    #[error("ip check offline")]
    Offline,
    #[error("forbidden ip: {0}")]
    Forbidden(Ipv4Addr),
    #[error("no ip found in response")]
    NoMatch,
    #[error("invalid ip address: {0}")]
    InvalidAddress(String),
    #[error("ip check network error: {0}")]
    Network(String),
    #[error("ip check timed out")]
    Timeout,
}

/// Last observed IP state (`IPConnectionState`: valid IP or a failure cause).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpState {
    Valid(Ipv4Addr),
    Offline,
    Forbidden(Ipv4Addr),
}

impl IpState {
    /// The address carried by a valid or forbidden observation.
    pub const fn ip(self) -> Option<Ipv4Addr> {
        match self {
            Self::Valid(ip) | Self::Forbidden(ip) => Some(ip),
            Self::Offline => None,
        }
    }
}

/// One recorded IP observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpObservation {
    pub state: IpState,
    pub observed_at_ms: i64,
}

/// Bounded IP observation history with last valid address tracking.
#[derive(Debug, Clone)]
pub struct IpHistory {
    entries: VecDeque<IpObservation>,
    capacity: usize,
    last_valid: Option<Ipv4Addr>,
}

impl IpHistory {
    pub const DEFAULT_CAPACITY: usize = 32;

    pub fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            capacity: capacity.max(1),
            last_valid: None,
        }
    }

    /// Record an observation, evicting the oldest entry beyond capacity.
    pub fn record(&mut self, state: IpState, observed_at_ms: i64) -> IpObservation {
        if let IpState::Valid(ip) = state {
            self.last_valid = Some(ip);
        }
        let observation = IpObservation {
            state,
            observed_at_ms,
        };
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(observation.clone());
        observation
    }

    pub fn latest(&self) -> Option<&IpObservation> {
        self.entries.back()
    }

    pub fn latest_state(&self) -> Option<IpState> {
        self.entries.back().map(|entry| entry.state)
    }

    pub fn last_valid(&self) -> Option<Ipv4Addr> {
        self.last_valid
    }

    pub fn entries(&self) -> impl Iterator<Item = &IpObservation> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Validate an address as a public unicast IPv4 (`IPv4` canonical per doc 14 §7.1).
pub fn validate_ip(ip: Ipv4Addr) -> Result<Ipv4Addr, IpCheckError> {
    if ip.is_unspecified() {
        return Err(IpCheckError::Offline);
    }
    let [a, b, c, _] = ip.octets();
    let cgnat = a == 100 && (64..=127).contains(&b);
    let reserved = a == 0
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || (240..=255).contains(&a);
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || cgnat
        || reserved
    {
        return Err(IpCheckError::InvalidRange(ip));
    }
    Ok(ip)
}

/// Extract the first regex capture group from `text`, parse it as IPv4 and validate the range.
pub fn extract_ip(text: &str, pattern: &Regex) -> Result<Ipv4Addr, IpCheckError> {
    let caps = pattern.captures(text).ok_or(IpCheckError::NoMatch)?;
    let raw = caps
        .get(1)
        .or_else(|| caps.get(0))
        .ok_or(IpCheckError::NoMatch)?
        .as_str();
    let ip: Ipv4Addr = raw
        .parse()
        .map_err(|_| IpCheckError::InvalidAddress(raw.to_string()))?;
    validate_ip(ip)
}

/// Compile `GlobalIPCheckPattern`, case-insensitive and DOTALL as in legacy `CustomWebIpCheck`.
pub fn compile_ip_pattern(pattern: &str) -> Result<Regex, IpCheckError> {
    Regex::new(&format!("(?is){pattern}")).map_err(|e| IpCheckError::InvalidPattern(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_public_ipv4_only() {
        assert_eq!(
            validate_ip("93.184.216.34".parse().expect("ip")),
            Ok("93.184.216.34".parse().expect("ip"))
        );
        assert!(matches!(
            validate_ip(Ipv4Addr::UNSPECIFIED),
            Err(IpCheckError::Offline)
        ));
        for private in [
            "127.0.0.1",
            "192.168.1.10",
            "10.0.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
        ] {
            let ip: Ipv4Addr = private.parse().expect("ip");
            assert!(
                matches!(validate_ip(ip), Err(IpCheckError::InvalidRange(_))),
                "{private}"
            );
        }
    }

    #[test]
    fn extracts_ip_from_response_with_pattern() {
        let balanced = compile_ip_pattern(r"(\d+\.\d+\.\d+\.\d+)").expect("pattern");
        let html = "<html>Current IP Address: 93.184.216.34</html>";
        assert_eq!(
            extract_ip(html, &balanced),
            Ok("93.184.216.34".parse().expect("ip"))
        );
        assert_eq!(
            extract_ip("no address here", &balanced),
            Err(IpCheckError::NoMatch)
        );
        assert!(matches!(
            extract_ip("Current IP: 192.168.0.5", &balanced),
            Err(IpCheckError::InvalidRange(_))
        ));
        assert!(matches!(
            compile_ip_pattern("("),
            Err(IpCheckError::InvalidPattern(_))
        ));
    }

    #[test]
    fn history_tracks_last_valid_and_bounds_length() {
        let mut history = IpHistory::new(2);
        assert!(history.is_empty());
        let first: Ipv4Addr = "93.184.216.34".parse().expect("ip");
        let second: Ipv4Addr = "93.184.216.35".parse().expect("ip");
        history.record(IpState::Valid(first), 100);
        history.record(IpState::Offline, 200);
        assert_eq!(history.last_valid(), Some(first));
        assert_eq!(history.latest_state(), Some(IpState::Offline));
        history.record(IpState::Valid(second), 300);
        assert_eq!(history.len(), 2);
        assert_eq!(history.last_valid(), Some(second));
        let states: Vec<IpState> = history.entries().map(|entry| entry.state).collect();
        assert_eq!(states, vec![IpState::Offline, IpState::Valid(second)]);
    }
}
