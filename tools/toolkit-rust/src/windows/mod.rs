//! Shared Windows OS adapters.
#[cfg(windows)]
pub(crate) mod native;
#[cfg(windows)]
pub(crate) mod registry;
pub mod elevation;
pub mod safe_paths;
pub mod uwp;
pub mod dialogs;
pub mod credential_dialog;
