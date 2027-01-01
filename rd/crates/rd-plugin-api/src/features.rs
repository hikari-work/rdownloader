//! Plugin capability flags preserved from the legacy feature set.

use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

bitflags::bitflags! {
    /// Capability flags a plugin advertises in its manifest and trait.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct PluginFeatures: u32 {
        const IMAGE_GALLERY = 1 << 0;
        const IMAGE_HOST = 1 << 1;
        const AUDIO_STREAMING = 1 << 2;
        const VIDEO_STREAMING = 1 << 3;
        const USENET = 1 << 4;
        const MULTIHOST = 1 << 5;
        const CAPTCHA_SOLVER = 1 << 6;
        const PASTEBIN = 1 << 7;
        const XXX = 1 << 8;
        const GENERIC = 1 << 9;
        const FAVICON = 1 << 10;
        const INTERNAL = 1 << 11;
        const ASSIGN_PLUGIN = 1 << 12;
        const COOKIE_LOGIN_ONLY = 1 << 13;
        const COOKIE_LOGIN_OPTIONAL = 1 << 14;
        const API_KEY_LOGIN = 1 << 15;
        const USERNAME_IS_EMAIL = 1 << 16;
        const PREMIUM = 1 << 17;
        const REWRITE_HOST = 1 << 18;
    }
}

impl Default for PluginFeatures {
    fn default() -> Self {
        Self::empty()
    }
}

impl PluginFeatures {
    /// Parse one `SCREAMING_SNAKE_CASE` feature name; unknown names return `None`.
    pub fn parse_name(name: &str) -> Option<Self> {
        let flag = match name {
            "IMAGE_GALLERY" => Self::IMAGE_GALLERY,
            "IMAGE_HOST" => Self::IMAGE_HOST,
            "AUDIO_STREAMING" => Self::AUDIO_STREAMING,
            "VIDEO_STREAMING" => Self::VIDEO_STREAMING,
            "USENET" => Self::USENET,
            "MULTIHOST" => Self::MULTIHOST,
            "CAPTCHA_SOLVER" => Self::CAPTCHA_SOLVER,
            "PASTEBIN" => Self::PASTEBIN,
            "XXX" => Self::XXX,
            "GENERIC" => Self::GENERIC,
            "FAVICON" => Self::FAVICON,
            "INTERNAL" => Self::INTERNAL,
            "ASSIGN_PLUGIN" => Self::ASSIGN_PLUGIN,
            "COOKIE_LOGIN_ONLY" => Self::COOKIE_LOGIN_ONLY,
            "COOKIE_LOGIN_OPTIONAL" => Self::COOKIE_LOGIN_OPTIONAL,
            "API_KEY_LOGIN" => Self::API_KEY_LOGIN,
            "USERNAME_IS_EMAIL" => Self::USERNAME_IS_EMAIL,
            "PREMIUM" => Self::PREMIUM,
            "REWRITE_HOST" => Self::REWRITE_HOST,
            _ => return None,
        };
        Some(flag)
    }

    /// All set flag names in `SCREAMING_SNAKE_CASE` order.
    pub fn names(&self) -> Vec<&'static str> {
        self.iter_names().map(|(name, _)| name).collect()
    }

    /// Combine a list of feature names; rejects unknown names.
    pub fn from_names<I, S>(names: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut flags = Self::empty();
        for name in names {
            let name = name.as_ref();
            let flag =
                Self::parse_name(name).ok_or_else(|| format!("unknown plugin feature: {name}"))?;
            flags.insert(flag);
        }
        Ok(flags)
    }
}

impl fmt::Display for PluginFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.names().join(","))
    }
}

impl Serialize for PluginFeatures {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let names = self.names();
        let mut seq = serializer.serialize_seq(Some(names.len()))?;
        for name in names {
            seq.serialize_element(name)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for PluginFeatures {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FeaturesVisitor;

        impl<'de> Visitor<'de> for FeaturesVisitor {
            type Value = PluginFeatures;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of SCREAMING_SNAKE_CASE plugin feature names")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut flags = PluginFeatures::empty();
                while let Some(name) = seq.next_element::<String>()? {
                    let flag = PluginFeatures::parse_name(&name).ok_or_else(|| {
                        de::Error::custom(format!("unknown plugin feature: {name}"))
                    })?;
                    flags.insert(flag);
                }
                Ok(flags)
            }
        }

        deserializer.deserialize_seq(FeaturesVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_round_trips_known_names() {
        let flags =
            PluginFeatures::GENERIC | PluginFeatures::INTERNAL | PluginFeatures::REWRITE_HOST;
        let json = serde_json::to_string(&flags).expect("serialize features");
        let back: PluginFeatures = serde_json::from_str(&json).expect("deserialize features");
        assert_eq!(back, flags);
        assert_eq!(json, r#"["GENERIC","INTERNAL","REWRITE_HOST"]"#);
    }

    #[test]
    fn unknown_feature_is_rejected() {
        assert!(serde_json::from_str::<PluginFeatures>(r#"["PREMIUM_CONFIG"]"#).is_err());
        assert_eq!(
            PluginFeatures::parse_name("MULTIHOST"),
            Some(PluginFeatures::MULTIHOST)
        );
        assert_eq!(PluginFeatures::parse_name("multihost"), None);
    }
}
