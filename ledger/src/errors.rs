use serde::{Deserialize, Serialize};
use signer_types::{CREATE_KEY_UNSUPPORTED_USE_EXISTING_ERROR_CODE, JsonRpcErrorObject};
use std::fmt;

/// Custom error type for the Ledger Signer application
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "details")]
pub enum AppError {
    /// Ledger devices cannot create keys through this signer, but users can select existing keys
    CreateKeyUnsupportedUseExisting,

    /// JSON-RPC method is not implemented by this signer
    UnsupportedMethod(String),

    /// JSON-RPC method name is invalid or unknown
    JsonRpcMethodNotFound(String),

    /// Ledger device connection errors
    DeviceConnection(String),

    /// Ledger device not found
    DeviceNotFound,

    /// Ledger app not open or wrong app
    WrongApp(String),

    /// Device communication timeout
    DeviceTimeout,

    /// User rejected operation on device
    UserRejected,

    /// Invalid derivation path format
    InvalidDerivationPath(String),

    /// Blind signing not enabled
    BlindSigningNotEnabled,

    /// Invalid transaction format
    InvalidTransaction(String),

    /// Signature operation failed
    SignatureFailed(String),

    /// Public key retrieval failed
    PublicKeyFailed(String),

    /// Device info retrieval failed
    DeviceInfoFailed(String),

    /// APDU communication error with status code
    ApduError { status: u16, message: String },

    /// Serialization/Deserialization errors
    SerializationError(String),

    /// Internal error (should be rare)
    Internal(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::CreateKeyUnsupportedUseExisting => {
                write!(f, "create_key is not supported; use an existing key")
            }
            AppError::UnsupportedMethod(method) => {
                write!(f, "{method} is not supported by ledger-signer")
            }
            AppError::JsonRpcMethodNotFound(method) => write!(f, "Invalid method: {method}"),
            AppError::DeviceConnection(msg) => write!(f, "Device connection error: {msg}"),
            AppError::DeviceNotFound => write!(
                f,
                "No Ledger devices found. Please ensure your Ledger is connected and unlocked"
            ),
            AppError::WrongApp(msg) => write!(f, "Wrong Ledger app: {msg}"),
            AppError::DeviceTimeout => write!(
                f,
                "Device timeout - please ensure the Sui app is open and device is unlocked"
            ),
            AppError::UserRejected => write!(f, "Transaction rejected by user on Ledger device"),
            AppError::InvalidDerivationPath(path) => write!(
                f,
                "Invalid derivation path '{path}': must be in format like 44'/784'/0'/0'/0'",
            ),
            AppError::BlindSigningNotEnabled => write!(f, "Blind signing must be enabled"),
            AppError::InvalidTransaction(msg) => write!(f, "Invalid transaction: {msg}"),
            AppError::SignatureFailed(msg) => write!(f, "Signature operation failed: {msg}"),
            AppError::PublicKeyFailed(msg) => write!(f, "Public key retrieval failed: {msg}"),
            AppError::DeviceInfoFailed(msg) => write!(f, "Device info retrieval failed: {msg}"),
            AppError::ApduError { status, message } => {
                write!(f, "Ledger device error 0x{status:04x}: {message}")
            }
            AppError::SerializationError(msg) => write!(f, "Serialization error: {msg}"),
            AppError::Internal(msg) => write!(f, "Internal error: {msg}"),
        }
    }
}

impl std::error::Error for AppError {}

/// Type alias for Results in this application
pub type AppResult<T> = Result<T, AppError>;

impl From<&AppError> for JsonRpcErrorObject {
    fn from(err: &AppError) -> Self {
        match err {
            AppError::CreateKeyUnsupportedUseExisting => JsonRpcErrorObject {
                code: CREATE_KEY_UNSUPPORTED_USE_EXISTING_ERROR_CODE,
                message: err.to_string(),
            },
            AppError::UnsupportedMethod(_) | AppError::JsonRpcMethodNotFound(_) => {
                JsonRpcErrorObject {
                    code: -32601,
                    message: err.to_string(),
                }
            }
            AppError::InvalidDerivationPath(_)
            | AppError::InvalidTransaction(_)
            | AppError::SerializationError(_) => JsonRpcErrorObject {
                code: -32602,
                message: err.to_string(),
            },
            _ => JsonRpcErrorObject {
                code: -32603,
                message: err.to_string(),
            },
        }
    }
}

// Conversion implementations for common error types

impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        // Try to downcast to our error type first
        if let Some(app_err) = err.downcast_ref::<AppError>() {
            return app_err.clone();
        }

        // Otherwise, convert to internal error
        AppError::Internal(err.to_string())
    }
}

impl From<ledger_lib::Error> for AppError {
    fn from(err: ledger_lib::Error) -> Self {
        match &err {
            ledger_lib::Error::Hid(_) => AppError::DeviceNotFound,
            ledger_lib::Error::Tcp(_)
            | ledger_lib::Error::Ble(_)
            | ledger_lib::Error::Closed
            | ledger_lib::Error::CannotReadBleDeviceProperties
            | ledger_lib::Error::CannotFindBleDeviceSpecs
            | ledger_lib::Error::NotConnectedAfterSuccessfulBleConnect
            | ledger_lib::Error::MissingReadOrWriteBleCharacteristics
            | ledger_lib::Error::UnexpectedMtuResponse => {
                AppError::DeviceConnection(err.to_string())
            }
            ledger_lib::Error::NoDevices => AppError::DeviceNotFound,
            ledger_lib::Error::InvalidDeviceIndex(index) => {
                AppError::Internal(format!("Invalid device index: {index}"))
            }
            ledger_lib::Error::Apdu(apdu_err) => {
                AppError::SerializationError(format!("APDU encode/decode error: {apdu_err}"))
            }
            ledger_lib::Error::Status(status) => AppError::ApduError {
                status: *status as u16,
                message: status.to_string(),
            },
            ledger_lib::Error::UnknownStatus(hi, lo) => AppError::ApduError {
                status: u16::from_be_bytes([*hi, *lo]),
                message: format!("Response error 0x{hi:02x}{lo:02x}"),
            },
            ledger_lib::Error::Timeout => AppError::DeviceTimeout,
            ledger_lib::Error::EmptyResponse | ledger_lib::Error::UnexpectedResponse => {
                AppError::DeviceConnection("Unexpected response from Ledger device".to_string())
            }
            ledger_lib::Error::DeviceInUse => {
                AppError::DeviceConnection("Device is already in use".to_string())
            }
            ledger_lib::Error::ApduSentToUnknownDeviceHandle
            | ledger_lib::Error::RequestChannelClosed
            | ledger_lib::Error::RequestResponseChannelClosed
            | ledger_lib::Error::UnexpectedResponseWhileListingDevices
            | ledger_lib::Error::UnexpectedResponseWhileConnecting
            | ledger_lib::Error::UnexpectedResponseWhileExchangingData => {
                AppError::Internal(err.to_string())
            }
        }
    }
}

impl From<base64::DecodeError> for AppError {
    fn from(err: base64::DecodeError) -> Self {
        AppError::SerializationError(format!("Base64 decode error: {err}"))
    }
}

impl From<std::num::ParseIntError> for AppError {
    fn from(err: std::num::ParseIntError) -> Self {
        AppError::InvalidDerivationPath(format!("Invalid number in path: {err}"))
    }
}

// Helper function to convert APDU status codes to AppError
pub fn apdu_status_to_error(status: u16) -> AppError {
    let (status, message) = match status {
        0x9000 => return AppError::Internal("Success status passed as error".to_string()),
        0x6802 => (
            status,
            "Invalid command or parameters. Please ensure the Sui app is open and unlocked",
        ),
        0x6985 => return AppError::UserRejected,
        0x6986 => (status, "Command not allowed - ensure Ledger is unlocked"),
        0x6A80 => (status, "Incorrect data sent to Ledger device"),
        0x6A82 => (status, "File not found on Ledger device"),
        0x6A86 => (status, "Incorrect parameters sent to Ledger device"),
        0x6B00 => (status, "Incorrect parameters P1 or P2"),
        0x6D00 => (status, "Instruction not supported"),
        0x6E00 => (status, "Class not supported"),
        _ => (status, "Unknown error"),
    };

    AppError::ApduError {
        status,
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn test_apdu_status_to_error() {
        // Test user rejection
        match apdu_status_to_error(0x6985) {
            AppError::UserRejected => (),
            _ => panic!("Expected UserRejected error"),
        }

        // Test device timeout related error
        match apdu_status_to_error(0x6802) {
            AppError::ApduError { status, message } => {
                assert_eq!(status, 0x6802);
                assert!(message.contains("Sui app"));
            }
            _ => panic!("Expected ApduError"),
        }
    }

    #[test]
    fn test_error_display() {
        let err = AppError::CreateKeyUnsupportedUseExisting;
        assert_eq!(
            err.to_string(),
            "create_key is not supported; use an existing key"
        );

        let err = AppError::DeviceNotFound;
        assert_eq!(
            err.to_string(),
            "No Ledger devices found. Please ensure your Ledger is connected and unlocked"
        );

        let err = AppError::InvalidDerivationPath("bad/path".to_string());
        assert!(err.to_string().contains("bad/path"));
        assert!(err.to_string().contains("44'/784'/0'/0'/0'"));
    }

    #[test]
    fn test_error_serialization() {
        let err = AppError::UserRejected;
        let json = serde_json::to_string(&err).unwrap();
        assert!(json.contains("UserRejected"));

        let err = AppError::ApduError {
            status: 0x6985,
            message: "Test message".to_string(),
        };
        let json = serde_json::to_string(&err).unwrap();
        // The JSON should contain the error type and details
        assert!(json.contains("ApduError"));
        assert!(json.contains("Test message"));
        // Status is serialized as decimal, not hex
        assert!(json.contains("27013")); // 0x6985 in decimal
    }

    #[test]
    fn test_json_rpc_error_codes() {
        let rpc_error: JsonRpcErrorObject = (&AppError::CreateKeyUnsupportedUseExisting).into();
        assert_eq!(
            rpc_error.code,
            CREATE_KEY_UNSUPPORTED_USE_EXISTING_ERROR_CODE
        );

        let rpc_error: JsonRpcErrorObject =
            (&AppError::UnsupportedMethod("sign_hashed".to_string())).into();
        assert_eq!(rpc_error.code, -32601);

        let rpc_error: JsonRpcErrorObject =
            (&AppError::JsonRpcMethodNotFound("bad_method".to_string())).into();
        assert_eq!(rpc_error.code, -32601);
    }

    #[test]
    fn test_error_conversions() {
        // Test base64 decode error conversion
        // Create an actual decode error by trying to decode invalid base64
        let decode_result = base64::engine::general_purpose::STANDARD.decode("invalid!@#$base64");
        let decode_err = decode_result.unwrap_err();
        let app_err: AppError = decode_err.into();
        match app_err {
            AppError::SerializationError(msg) => assert!(msg.contains("Base64")),
            _ => panic!("Expected SerializationError"),
        }

        // Test parse int error conversion
        let parse_err = "not_a_number".parse::<u32>().unwrap_err();
        let app_err: AppError = parse_err.into();
        match app_err {
            AppError::InvalidDerivationPath(msg) => assert!(msg.contains("Invalid number")),
            _ => panic!("Expected InvalidDerivationPath"),
        }
    }
}
