#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    #[error("Path traversal attempt detected")]
    PathTraversal,
    #[error("Resource not found")]
    NotFound,
    #[error("Folder not found")]
    FolderNotFound,
    #[error("Permission denied")]
    PermissionDenied,
    #[error("Internal server error")]
    Internal,
    #[error("Missing or malformed request")]
    BadRequest,
    #[error("Change feed is not running")]
    FeedUnavailable,
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        if error.raw_os_error() == Some(SYMLINK) {
            return Self::NotFound;
        }

        match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => Self::NotFound,
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            std::io::ErrorKind::InvalidFilename => Self::BadRequest,
            _ => Self::Internal,
        }
    }
}

#[cfg(unix)]
const SYMLINK: i32 = libc::ELOOP;

#[cfg(windows)]
const SYMLINK: i32 = windows_sys::Win32::Foundation::ERROR_STOPPED_ON_SYMLINK.cast_signed();

impl From<tokio::task::JoinError> for AppError {
    fn from(_: tokio::task::JoinError) -> Self {
        Self::Internal
    }
}

impl axum::response::IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let level = if self == Self::Internal {
            log::Level::Error
        } else {
            log::Level::Debug
        };
        log::log!(level, "API error: {self}");

        let status = match self {
            Self::PermissionDenied | Self::PathTraversal => axum::http::StatusCode::FORBIDDEN,
            Self::NotFound | Self::FolderNotFound => axum::http::StatusCode::NOT_FOUND,
            Self::Internal => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::BadRequest => axum::http::StatusCode::BAD_REQUEST,
            Self::FeedUnavailable => axum::http::StatusCode::SERVICE_UNAVAILABLE,
        };

        let mut response = axum::response::IntoResponse::into_response(status);

        if self == Self::FolderNotFound {
            response.headers_mut().insert(
                "x-not-found",
                axum::http::HeaderValue::from_static("folder"),
            );
        }

        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse as _;

    thread_local! {
        static LOGGED: std::cell::RefCell<Vec<log::Level>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    struct Recorder;

    impl log::Log for Recorder {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }

        fn log(&self, record: &log::Record) {
            LOGGED.with_borrow_mut(|logged| logged.push(record.level()));
        }

        fn flush(&self) {}
    }

    #[test]
    fn only_a_failure_of_the_server_is_logged_as_an_error() {
        log::set_logger(&Recorder).unwrap();
        log::set_max_level(log::LevelFilter::Trace);

        for error in [
            AppError::PathTraversal,
            AppError::NotFound,
            AppError::FolderNotFound,
            AppError::PermissionDenied,
            AppError::Internal,
            AppError::BadRequest,
            AppError::FeedUnavailable,
        ] {
            let _ = error.into_response();
            let as_error = LOGGED.take().contains(&log::Level::Error);
            assert_eq!(as_error, error == AppError::Internal, "{error}");
        }
    }
}
