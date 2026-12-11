//! WPware: find web shells, backdoors and tampering in a WordPress install.
//!
//! The library only ever **reads** files. It never executes PHP, never
//! follows symbolic links, and only talks to wordpress.org to fetch the
//! official checksums.

pub mod baseline;
pub mod checksums;
pub mod db;
pub mod deobf;
pub mod finding;
pub mod hardening;
pub mod heuristics;
pub mod ignore;
pub mod locations;
pub mod output;
pub mod scan;
pub mod signatures;
pub mod wp;

pub use finding::{Category, Finding, Lang, Severity};
pub use scan::{Options, Report, scan};
