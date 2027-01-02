//! Authentication credentials and challenge parsing (docs/rust-gpui/12-networking-http.md §6).

use std::fmt;

use base64::Engine;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    Basic,
    Bearer,
    Other,
}

/// Parsed `WWW-Authenticate` / `Proxy-Authenticate` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    pub scheme: AuthScheme,
    pub raw_scheme: String,
    pub realm: Option<String>,
}

/// Credential entry scoped to an optional host. Debug output never includes secrets.
#[derive(Clone)]
pub enum Auth {
    /// HTTP Basic credentials; `host = None` matches any host.
    Basic {
        host: Option<String>,
        user: String,
        pass: String,
    },
    /// Bearer token; `host = None` matches any host.
    Bearer { host: Option<String>, token: String },
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { host, user, .. } => f
                .debug_struct("Auth::Basic")
                .field("host", host)
                .field("user", user)
                .field("pass", &"[redacted]")
                .finish(),
            Self::Bearer { host, .. } => f
                .debug_struct("Auth::Bearer")
                .field("host", host)
                .field("token", &"[redacted]")
                .finish(),
        }
    }
}

impl Auth {
    pub fn basic(user: impl Into<String>, pass: impl Into<String>) -> Self {
        Self::Basic {
            host: None,
            user: user.into(),
            pass: pass.into(),
        }
    }

    pub fn basic_for(
        host: impl Into<String>,
        user: impl Into<String>,
        pass: impl Into<String>,
    ) -> Self {
        Self::Basic {
            host: Some(host.into().to_ascii_lowercase()),
            user: user.into(),
            pass: pass.into(),
        }
    }

    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer {
            host: None,
            token: token.into(),
        }
    }

    pub fn bearer_for(host: impl Into<String>, token: impl Into<String>) -> Self {
        Self::Bearer {
            host: Some(host.into().to_ascii_lowercase()),
            token: token.into(),
        }
    }

    /// Build Basic auth from URL user-info.
    pub fn from_url_userinfo(url: &Url) -> Option<Self> {
        if url.username().is_empty() && url.password().is_none() {
            return None;
        }
        let host = url.host_str()?.to_ascii_lowercase();
        Some(Self::basic_for(
            host,
            url.username(),
            url.password().unwrap_or(""),
        ))
    }

    pub fn host(&self) -> Option<&str> {
        match self {
            Self::Basic { host, .. } | Self::Bearer { host, .. } => host.as_deref(),
        }
    }

    pub fn scheme(&self) -> AuthScheme {
        match self {
            Self::Basic { .. } => AuthScheme::Basic,
            Self::Bearer { .. } => AuthScheme::Bearer,
        }
    }

    /// True when the credential may be sent to `host`.
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        match self.host() {
            None => true,
            Some(scope) => {
                host == scope
                    || (host.len() > scope.len()
                        && host.ends_with(scope)
                        && host.as_bytes()[host.len() - scope.len() - 1] == b'.')
            }
        }
    }

    /// Value for the `Authorization` header.
    pub fn header_value(&self) -> String {
        match self {
            Self::Basic { user, pass, .. } => {
                let encoded =
                    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
                format!("Basic {encoded}")
            }
            Self::Bearer { token, .. } => format!("Bearer {token}"),
        }
    }
}

/// Parse the first challenge of a `WWW-Authenticate` header.
pub fn parse_challenge(header: &str) -> Option<AuthChallenge> {
    let trimmed = header.trim();
    let raw_scheme = trimmed.split_whitespace().next()?.to_string();
    let scheme = match raw_scheme.to_ascii_lowercase().as_str() {
        "basic" => AuthScheme::Basic,
        "bearer" => AuthScheme::Bearer,
        _ => AuthScheme::Other,
    };
    let realm = extract_param(trimmed, "realm");
    Some(AuthChallenge {
        scheme,
        raw_scheme,
        realm,
    })
}

fn extract_param(header: &str, key: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let needle = format!("{key}=");
    let idx = lower.find(&needle)?;
    let rest = header[idx + needle.len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"').unwrap_or(stripped.len());
        Some(stripped[..end].to_string())
    } else {
        let end = rest.find([',', ' ']).unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

/// Pick the first credential matching the target host and optional challenge scheme.
pub fn find_auth<'a>(
    auths: &'a [Auth],
    host: &str,
    challenge: Option<&AuthChallenge>,
) -> Option<&'a Auth> {
    auths.iter().find(|auth| {
        auth.matches_host(host)
            && match challenge {
                None => true,
                Some(ch) => match ch.scheme {
                    AuthScheme::Basic => auth.scheme() == AuthScheme::Basic,
                    AuthScheme::Bearer => auth.scheme() == AuthScheme::Bearer,
                    AuthScheme::Other => false,
                },
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_and_bearer_header_values() {
        assert_eq!(
            Auth::basic("Aladdin", "open sesame").header_value(),
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(Auth::bearer("tok123").header_value(), "Bearer tok123");
        let scoped = Auth::basic_for("example.com", "u", "p");
        assert!(scoped.matches_host("example.com"));
        assert!(scoped.matches_host("www.example.com"));
        assert!(!scoped.matches_host("notexample.com"));
        assert!(Auth::basic("u", "p").matches_host("anything.test"));
    }

    #[test]
    fn debug_redacts_credentials() {
        let basic = format!("{:?}", Auth::basic("user", "topsecret"));
        assert!(!basic.contains("topsecret"));
        let bearer = format!("{:?}", Auth::bearer("magic-token"));
        assert!(!bearer.contains("magic-token"));
    }

    #[test]
    fn parses_basic_challenge_and_matches_credentials() {
        let ch = parse_challenge("Basic realm=\"Restricted\"").unwrap();
        assert_eq!(ch.scheme, AuthScheme::Basic);
        assert_eq!(ch.realm.as_deref(), Some("Restricted"));
        let auths = vec![Auth::bearer("t"), Auth::basic("u", "p")];
        assert!(matches!(
            find_auth(&auths, "x.test", Some(&ch)),
            Some(Auth::Basic { .. })
        ));
        let parent =
            Auth::from_url_userinfo(&Url::parse("https://alice:secret@host.test/a").unwrap())
                .unwrap();
        assert_eq!(parent.host(), Some("host.test"));
        assert_eq!(parent.header_value(), "Basic YWxpY2U6c2VjcmV0");
        assert!(Auth::from_url_userinfo(&Url::parse("https://host.test/a").unwrap()).is_none());
    }

    #[test]
    fn unknown_challenge_scheme_does_not_match() {
        let ch = parse_challenge("Digest realm=\"r\", nonce=\"n\"").unwrap();
        assert_eq!(ch.scheme, AuthScheme::Other);
        let auths = vec![Auth::basic("u", "p")];
        assert!(find_auth(&auths, "x.test", Some(&ch)).is_none());
    }
}
