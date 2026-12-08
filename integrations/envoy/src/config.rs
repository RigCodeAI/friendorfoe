//! Settings, read from environment variables.

use std::net::SocketAddr;

use friendorfoe_facade::{Mode, Options};

use crate::processor::Behaviour;

/// Everything the sidecar needs to start.
#[derive(Debug, Clone)]
pub struct Config {
    /// Path of the policy bundle.
    pub policy_path: String,
    /// Address the gRPC server listens on.
    pub listen: SocketAddr,
    pub options: Options,
    pub behaviour: Behaviour,
}

impl Config {
    /// Read the settings from the process environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Read the settings through `lookup`, which returns a variable's value.
    ///
    /// The sidecar observes unless told to enforce: a new deployment should
    /// show what it would block before it blocks anything.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let get = |name: &str| lookup(name).filter(|value| !value.is_empty());

        let policy_path =
            get("FRIENDORFOE_POLICY").ok_or("FRIENDORFOE_POLICY must name the policy file")?;
        let listen = get("FRIENDORFOE_LISTEN").unwrap_or_else(|| "0.0.0.0:9000".to_string());
        let listen = listen
            .parse()
            .map_err(|_| format!("FRIENDORFOE_LISTEN is not an address: {listen}"))?;

        let mode = match get("FRIENDORFOE_MODE").as_deref() {
            None | Some("observe") => Mode::Observe,
            Some("enforce") => Mode::Enforce,
            Some(other) => {
                return Err(format!(
                    "FRIENDORFOE_MODE must be observe or enforce, not {other}"
                ))
            }
        };

        let mut options = Options {
            mode,
            policy_hmac_secret: get("FRIENDORFOE_POLICY_HMAC_SECRET"),
            policy_ed25519_public_key: get("FRIENDORFOE_POLICY_ED25519_PUBLIC_KEY"),
            jwt_secret: get("FRIENDORFOE_JWT_SECRET").map(String::into_bytes),
            session_canary_key: get("FRIENDORFOE_SESSION_CANARY_KEY").map(String::into_bytes),
            step_up_secret: get("FRIENDORFOE_STEP_UP_SECRET").map(String::into_bytes),
            ..Options::default()
        };
        if let Some(prefix) = get("FRIENDORFOE_SESSION_CANARY_PREFIX") {
            options.session_canary_prefix = prefix;
        }

        let mut behaviour = Behaviour::default();
        if let Some(bytes) = get("FRIENDORFOE_MAX_BODY_BYTES") {
            behaviour.max_body_bytes = bytes
                .parse()
                .map_err(|_| format!("FRIENDORFOE_MAX_BODY_BYTES is not a number: {bytes}"))?;
        }
        if let Some(header) = get("FRIENDORFOE_CLIENT_IP_HEADER") {
            behaviour.client_ip_header = header.to_ascii_lowercase();
        }
        behaviour.expose_reason = match get("FRIENDORFOE_EXPOSE_REASON").as_deref() {
            None | Some("false" | "0") => false,
            Some("true" | "1") => true,
            Some(other) => {
                return Err(format!(
                    "FRIENDORFOE_EXPOSE_REASON must be true or false, not {other}"
                ))
            }
        };

        Ok(Self {
            policy_path,
            listen,
            options,
            behaviour,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(vars: &[(&str, &str)]) -> Result<Config, String> {
        Config::from_lookup(|name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn only_the_policy_is_required_and_the_default_observes() {
        let config = config(&[("FRIENDORFOE_POLICY", "/etc/policy.json")]).unwrap();
        assert_eq!(config.policy_path, "/etc/policy.json");
        assert_eq!(config.listen.port(), 9000);
        assert_eq!(config.options.mode, Mode::Observe);
        assert_eq!(config.behaviour, Behaviour::default());
        assert!(config.options.jwt_secret.is_none());
        assert!(config.options.step_up_secret.is_none());
    }

    #[test]
    fn secrets_are_read_and_never_shown() {
        let config = config(&[
            ("FRIENDORFOE_POLICY", "p.json"),
            ("FRIENDORFOE_JWT_SECRET", "bearer-token-secret"),
            ("FRIENDORFOE_STEP_UP_SECRET", "login-service-proof-key"),
            (
                "FRIENDORFOE_SESSION_CANARY_KEY",
                "canary-key-of-enough-bytes",
            ),
            ("FRIENDORFOE_POLICY_HMAC_SECRET", "policy-signing-secret"),
        ])
        .unwrap();
        assert_eq!(
            config.options.step_up_secret.as_deref(),
            Some(&b"login-service-proof-key"[..])
        );
        let shown = format!("{config:?}");
        for secret in [
            "bearer-token-secret",
            "login-service-proof-key",
            "canary-key-of-enough-bytes",
            "policy-signing-secret",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }

        // An empty variable is an unset one.
        let unset = super::Config::from_lookup(|name| match name {
            "FRIENDORFOE_POLICY" => Some("p.json".to_string()),
            "FRIENDORFOE_STEP_UP_SECRET" => Some(String::new()),
            _ => None,
        })
        .unwrap();
        assert!(unset.options.step_up_secret.is_none());
    }

    #[test]
    fn every_setting_is_read() {
        let config = config(&[
            ("FRIENDORFOE_POLICY", "p.json"),
            ("FRIENDORFOE_LISTEN", "127.0.0.1:7000"),
            ("FRIENDORFOE_MODE", "enforce"),
            ("FRIENDORFOE_POLICY_HMAC_SECRET", "s"),
            ("FRIENDORFOE_JWT_SECRET", "j"),
            ("FRIENDORFOE_MAX_BODY_BYTES", "4096"),
            ("FRIENDORFOE_CLIENT_IP_HEADER", "X-Real-IP"),
            ("FRIENDORFOE_EXPOSE_REASON", "true"),
        ])
        .unwrap();
        assert_eq!(config.listen.to_string(), "127.0.0.1:7000");
        assert_eq!(config.options.mode, Mode::Enforce);
        assert_eq!(config.options.policy_hmac_secret.as_deref(), Some("s"));
        assert_eq!(config.options.jwt_secret.as_deref(), Some(&b"j"[..]));
        assert_eq!(config.behaviour.max_body_bytes, 4096);
        assert_eq!(config.behaviour.client_ip_header, "x-real-ip");
        assert!(config.behaviour.expose_reason);
    }

    #[test]
    fn mistakes_are_named() {
        assert!(config(&[]).unwrap_err().contains("FRIENDORFOE_POLICY"));
        let bad_mode = config(&[("FRIENDORFOE_POLICY", "p"), ("FRIENDORFOE_MODE", "block")]);
        assert!(bad_mode.unwrap_err().contains("observe or enforce"));
        let bad_listen = config(&[("FRIENDORFOE_POLICY", "p"), ("FRIENDORFOE_LISTEN", "nine")]);
        assert!(bad_listen.unwrap_err().contains("FRIENDORFOE_LISTEN"));
    }
}
