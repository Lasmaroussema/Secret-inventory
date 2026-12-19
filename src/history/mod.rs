//! Historical intelligence: snapshot comparison and drift detection.

pub mod drift;

pub use drift::{diff, latest_pair, AttributeChange, DiffReport};
