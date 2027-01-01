//! MyJD settings view-model: connect form validation and status derivation.

use rd_core::ServiceError;
use serde::{Deserialize, Serialize};

use crate::bridge::{AppBackend, DirectConnectMode, MyJdConnectRequest, UiCommand};
use crate::state::{AppState, MyJdState, MyJdStatus};

/// Default local/remote MyJD direct port (doc 15).
pub const DEFAULT_MYJD_PORT: u16 = 3129;

/// Form fields that can fail validation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MyJdField {
    /// Email address.
    Email,
    /// Account password.
    Password,
    /// Device name.
    DeviceName,
    /// Manual local port.
    LocalPort,
    /// Manual remote port.
    RemotePort,
}

impl MyJdField {
    /// `rd-i18n` key for the field label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Email => "myjd.email",
            Self::Password => "myjd.password",
            Self::DeviceName => "myjd.device_name",
            Self::LocalPort => "myjd.local_port",
            Self::RemotePort => "myjd.remote_port",
        }
    }

    /// `rd-i18n` key for the validation message.
    pub fn error_key(self) -> &'static str {
        match self {
            Self::Email => "myjd.validation.email",
            Self::Password => "myjd.validation.password",
            Self::DeviceName => "myjd.validation.device",
            Self::LocalPort | Self::RemotePort => "myjd.validation.port",
        }
    }
}

/// Editable MyJD connect form.
#[derive(Clone, PartialEq, Eq)]
pub struct MyJdConnectForm {
    /// Account email.
    pub email: String,
    /// Account password; redacted in `Debug`.
    pub password: String,
    /// Device name shown in MyJD.
    pub device_name: String,
    /// Connect automatically on startup.
    pub auto_connect: bool,
    /// Direct connection mode.
    pub direct_connect_mode: DirectConnectMode,
    /// Manual local port text.
    pub local_port: String,
    /// Manual remote port text.
    pub remote_port: String,
}

impl std::fmt::Debug for MyJdConnectForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MyJdConnectForm")
            .field("email", &self.email)
            .field("password", &"[redacted]")
            .field("device_name", &self.device_name)
            .field("auto_connect", &self.auto_connect)
            .field("direct_connect_mode", &self.direct_connect_mode)
            .field("local_port", &self.local_port)
            .field("remote_port", &self.remote_port)
            .finish()
    }
}

impl MyJdConnectForm {
    /// Empty form with the default manual ports.
    pub fn new(device_name: impl Into<String>) -> Self {
        Self {
            email: String::new(),
            password: String::new(),
            device_name: device_name.into(),
            auto_connect: false,
            direct_connect_mode: DirectConnectMode::None,
            local_port: DEFAULT_MYJD_PORT.to_string(),
            remote_port: DEFAULT_MYJD_PORT.to_string(),
        }
    }

    /// Validates the form and builds the connect request.
    pub fn validate(&self) -> Result<MyJdConnectRequest, Vec<MyJdField>> {
        let mut errors = Vec::new();
        if !is_valid_email(&self.email) {
            errors.push(MyJdField::Email);
        }
        if self.password.is_empty() {
            errors.push(MyJdField::Password);
        }
        if self.device_name.trim().is_empty() {
            errors.push(MyJdField::DeviceName);
        }
        let local_port = parse_port(&self.local_port);
        if local_port.is_none() {
            errors.push(MyJdField::LocalPort);
        }
        let remote_port = parse_port(&self.remote_port);
        if remote_port.is_none() {
            errors.push(MyJdField::RemotePort);
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let local_port = local_port.expect("validated local port");
        let remote_port = remote_port.expect("validated remote port");
        Ok(MyJdConnectRequest {
            email: self.email.trim().to_owned(),
            password: self.password.clone(),
            device_name: self.device_name.trim().to_owned(),
            auto_connect: self.auto_connect,
            direct_connect_mode: self.direct_connect_mode,
            local_port,
            remote_port,
        })
    }

    /// Validated connect command.
    pub fn connect_command(&self) -> Result<UiCommand, Vec<MyJdField>> {
        self.validate().map(UiCommand::MyJdConnect)
    }

    /// Disconnect command.
    pub fn disconnect_command() -> UiCommand {
        UiCommand::MyJdDisconnect
    }
}

fn is_valid_email(email: &str) -> bool {
    let email = email.trim();
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let mut parts = domain.split('.');
    parts.all(|p| !p.is_empty()) && domain.contains('.')
}

fn parse_port(text: &str) -> Option<u16> {
    let value: u32 = text.trim().parse().ok()?;
    if (1..=65_535).contains(&value) {
        Some(value as u16)
    } else {
        None
    }
}

/// Derived MyJD panel state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MyJdViewModel {
    /// Editable form.
    pub form: MyJdConnectForm,
    /// Connection status from the host snapshot.
    pub status: MyJdStatus,
}

impl MyJdViewModel {
    /// Builds the view-model for `state`.
    pub fn from_state(state: &AppState, form: MyJdConnectForm) -> Self {
        Self {
            form,
            status: state.myjd.clone(),
        }
    }

    /// `rd-i18n` key for the connection status label.
    pub fn status_key(&self) -> &'static str {
        match self.status.state {
            MyJdState::Disconnected => "myjd.status.disconnected",
            MyJdState::Connecting => "myjd.status.connecting",
            MyJdState::Connected => "myjd.status.connected",
            MyJdState::Error => "myjd.status.error",
        }
    }

    /// True when a connect request can be sent.
    pub fn can_connect(&self) -> bool {
        !matches!(
            self.status.state,
            MyJdState::Connected | MyJdState::Connecting
        )
    }

    /// True when a disconnect request can be sent.
    pub fn can_disconnect(&self) -> bool {
        matches!(
            self.status.state,
            MyJdState::Connected | MyJdState::Connecting
        )
    }

    /// Validated connect command; errors map to form fields.
    pub fn connect(&self) -> Result<UiCommand, Vec<MyJdField>> {
        if !self.can_connect() {
            return Err(Vec::new());
        }
        self.form.connect_command()
    }

    /// Disconnect command when allowed.
    pub fn disconnect(&self) -> Option<UiCommand> {
        self.can_disconnect()
            .then(MyJdConnectForm::disconnect_command)
    }

    /// Sends the validated connect request through the backend.
    pub fn submit(&self, backend: &dyn AppBackend) -> Result<(), MyJdSubmitError> {
        match self.connect() {
            Ok(command) => backend.send(command).map_err(MyJdSubmitError::Backend),
            Err(fields) if fields.is_empty() => Err(MyJdSubmitError::NotAllowed),
            Err(fields) => Err(MyJdSubmitError::Invalid(fields)),
        }
    }
}

/// Error from submitting the MyJD form.
#[derive(Debug, thiserror::Error)]
pub enum MyJdSubmitError {
    /// Form has invalid fields.
    #[error("invalid myjd form fields: {0:?}")]
    Invalid(Vec<MyJdField>),
    /// Connect/disconnect is not allowed in the current state.
    #[error("myjd action not allowed in current state")]
    NotAllowed,
    /// Backend rejected the command.
    #[error("backend error: {0}")]
    Backend(#[from] ServiceError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::fixture_state;
    use crate::state::MyJdState;

    fn valid_form() -> MyJdConnectForm {
        let mut form = MyJdConnectForm::new("desktop");
        form.email = "user@example.com".into();
        form.password = "hunter2".into();
        form.direct_connect_mode = DirectConnectMode::LanWanManual;
        form
    }

    #[test]
    fn valid_form_builds_connect_command() {
        let form = valid_form();
        let command = form.connect_command().expect("valid");
        match command {
            UiCommand::MyJdConnect(request) => {
                assert_eq!(request.email, "user@example.com");
                assert_eq!(request.password, "hunter2");
                assert_eq!(request.device_name, "desktop");
                assert_eq!(request.direct_connect_mode, DirectConnectMode::LanWanManual);
                assert_eq!(request.local_port, 3129);
                assert_eq!(request.remote_port, 3129);
            }
            _ => panic!("expected MyJdConnect"),
        }
        assert_eq!(
            MyJdConnectForm::disconnect_command(),
            UiCommand::MyJdDisconnect
        );
    }

    #[test]
    fn invalid_fields_reported_without_sending() {
        let mut form = MyJdConnectForm::new("  ");
        form.email = "not-an-email".into();
        form.password = String::new();
        form.local_port = "0".into();
        form.remote_port = "70000".into();
        let errors = form.validate().unwrap_err();
        assert_eq!(
            errors,
            vec![
                MyJdField::Email,
                MyJdField::Password,
                MyJdField::DeviceName,
                MyJdField::LocalPort,
                MyJdField::RemotePort,
            ]
        );
        let i18n = crate::i18n_keys::i18n();
        for field in errors {
            assert_ne!(i18n.t(field.label_key()), field.label_key());
            assert_ne!(i18n.t(field.error_key()), field.error_key());
        }
        let mut edge = valid_form();
        edge.email = "a@b".into();
        assert_eq!(edge.validate().unwrap_err(), vec![MyJdField::Email]);
        edge.email = "a@@b.com".into();
        assert_eq!(edge.validate().unwrap_err(), vec![MyJdField::Email]);
        edge.email = "@b.com".into();
        assert_eq!(edge.validate().unwrap_err(), vec![MyJdField::Email]);
    }

    #[test]
    fn debug_output_redacts_password() {
        let form = valid_form();
        let text = format!("{form:?}");
        assert!(text.contains("[redacted]"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn status_derives_enablement_and_labels() {
        let i18n = crate::i18n_keys::i18n();
        for (state, key, can_connect, can_disconnect) in [
            (
                MyJdState::Disconnected,
                "myjd.status.disconnected",
                true,
                false,
            ),
            (MyJdState::Connecting, "myjd.status.connecting", false, true),
            (MyJdState::Connected, "myjd.status.connected", false, true),
            (MyJdState::Error, "myjd.status.error", true, false),
        ] {
            let mut host = fixture_state();
            host.myjd.state = state;
            let vm = MyJdViewModel::from_state(&host, valid_form());
            assert_eq!(vm.status_key(), key);
            assert_ne!(i18n.t(vm.status_key()), key);
            assert_eq!(vm.can_connect(), can_connect, "{state:?}");
            assert_eq!(vm.can_disconnect(), can_disconnect, "{state:?}");
            assert_eq!(vm.disconnect().is_some(), can_disconnect);
            if can_connect {
                assert!(vm.connect().is_ok());
            } else {
                assert_eq!(vm.connect(), Err(Vec::new()));
            }
        }
    }

    #[test]
    fn submit_sends_connect_through_backend() {
        let backend = crate::bridge::InMemoryBackend::fixture();
        let host = fixture_state();
        let vm = MyJdViewModel::from_state(&host, valid_form());
        vm.submit(&backend).expect("sent");
        assert!(matches!(
            backend.sent_commands().as_slice(),
            [UiCommand::MyJdConnect(_)]
        ));

        let mut invalid_form = valid_form();
        invalid_form.password.clear();
        let vm = MyJdViewModel::from_state(&host, invalid_form);
        assert!(matches!(
            vm.submit(&backend),
            Err(MyJdSubmitError::Invalid(fields)) if fields == vec![MyJdField::Password]
        ));

        let mut connected = fixture_state();
        connected.myjd.state = MyJdState::Connected;
        let vm = MyJdViewModel::from_state(&connected, valid_form());
        assert!(matches!(
            vm.submit(&backend),
            Err(MyJdSubmitError::NotAllowed)
        ));
        assert_eq!(backend.sent_commands().len(), 1);
    }
}
