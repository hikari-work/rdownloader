//! Mapping legacy extraction exit codes and errors onto [`ExtractionStatus`] (doc 14 §5.8).

use rd_core::ExtractionStatus;

use crate::ExtractError;

/// Legacy `ExtractionControllerConstants` exit codes (doc 14 §5.8).
pub const EXIT_SUCCESS: u8 = 0;
pub const EXIT_WARNING: u8 = 1;
pub const EXIT_FATAL: u8 = 2;
pub const EXIT_CRC: u8 = 3;
pub const EXIT_INCOMPLETE: u8 = 4;
pub const EXIT_WRITE_ERROR: u8 = 5;
pub const EXIT_CREATE_ERROR: u8 = 9;
pub const EXIT_OUTPUT_EXISTS: u8 = 10;
pub const EXIT_USER_BREAK: u8 = 255;

/// Map a legacy extraction exit code onto the shared status enum.
pub const fn status_from_exit_code(code: u8) -> ExtractionStatus {
    match code {
        EXIT_SUCCESS => ExtractionStatus::Successful,
        EXIT_CRC => ExtractionStatus::ErrorCrc,
        EXIT_INCOMPLETE => ExtractionStatus::ErrorFileNotFound,
        _ => ExtractionStatus::Error,
    }
}

impl ExtractError {
    /// Status shown in the extraction column for this error.
    pub const fn status(&self) -> ExtractionStatus {
        match self {
            Self::Crc => ExtractionStatus::ErrorCrc,
            Self::NotEnoughSpace => ExtractionStatus::ErrorNotEnoughSpace,
            Self::NotFound(_) => ExtractionStatus::ErrorFileNotFound,
            Self::PasswordRequired | Self::WrongPassword => ExtractionStatus::ErrorPw,
            _ => ExtractionStatus::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_map_to_legacy_statuses() {
        assert_eq!(status_from_exit_code(0), ExtractionStatus::Successful);
        assert_eq!(status_from_exit_code(1), ExtractionStatus::Error);
        assert_eq!(status_from_exit_code(2), ExtractionStatus::Error);
        assert_eq!(status_from_exit_code(3), ExtractionStatus::ErrorCrc);
        assert_eq!(
            status_from_exit_code(4),
            ExtractionStatus::ErrorFileNotFound
        );
        assert_eq!(status_from_exit_code(5), ExtractionStatus::Error);
        assert_eq!(status_from_exit_code(9), ExtractionStatus::Error);
        assert_eq!(status_from_exit_code(10), ExtractionStatus::Error);
        assert_eq!(status_from_exit_code(255), ExtractionStatus::Error);
    }

    #[test]
    fn error_kinds_map_to_extraction_statuses() {
        assert_eq!(ExtractError::Crc.status(), ExtractionStatus::ErrorCrc);
        assert_eq!(
            ExtractError::NotEnoughSpace.status(),
            ExtractionStatus::ErrorNotEnoughSpace
        );
        assert_eq!(
            ExtractError::NotFound("x".into()).status(),
            ExtractionStatus::ErrorFileNotFound
        );
        assert_eq!(
            ExtractError::PasswordRequired.status(),
            ExtractionStatus::ErrorPw
        );
        assert_eq!(
            ExtractError::WrongPassword.status(),
            ExtractionStatus::ErrorPw
        );
        assert_eq!(
            ExtractError::LimitExceeded("x").status(),
            ExtractionStatus::Error
        );
    }
}
