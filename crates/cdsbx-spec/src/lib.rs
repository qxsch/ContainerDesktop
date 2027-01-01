//! The cdsbx sandbox YAML as data, with no dependency on the VM host: the shorthand and canonical form of a network
//! policy, the schema of the files, and findings with positions. The command line, the engine and the visual editor
//! all use it, so they agree on what a file says.
pub mod credential;
pub mod diag;
pub mod locate;
pub mod network;
pub mod pathpat;
pub mod paths;
pub mod schema;
pub mod scope;
pub mod target;

pub use diag::{closest, Diagnostic, Report, Severity};
