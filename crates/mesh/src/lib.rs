//! The networks a device joins. A network is not a proxy: its names and addresses are its own
//! before any mode or rule is asked, and it runs for as long as the core does.

mod claims;
pub mod digest;
mod remembered;
mod tailnet;

pub use claims::{Claims, LeftOut};
pub use remembered::{SUFFIXES_FILE, StateFile};
pub use tailnet::{Snapshot, Tailnet};
