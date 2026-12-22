//! Linux publication adapter over the same rule parsing and build modules used by the Windows Toolkit.
//! Only these shared modules are linked; no GUI, provider, scheduler or Windows dependency.
#[path = "../../toolkit-rust/src/logging.rs"]
pub mod logging;
#[path = "../../toolkit-rust/src/paths.rs"]
pub mod paths;
#[path = "../../toolkit-rust/src/mrs/domain.rs"]
pub mod domain;
#[path = "../../toolkit-rust/src/mrs/ip.rs"]
pub mod ip;
#[path = "../../toolkit-rust/src/mrs/merge.rs"]
pub mod merge;
#[path = "../../toolkit-rust/src/mrs/source.rs"]
pub mod source;
#[path = "../../toolkit-rust/src/mrs/provenance.rs"]
pub mod provenance;
#[path = "../../toolkit-rust/src/mrs/report.rs"]
pub mod report;
#[path = "../../toolkit-rust/src/mrs/build.rs"]
pub mod build;
pub mod public;
pub mod cdn;
