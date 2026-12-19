//! Connectors: one module per provider, sharing a small interface.

#[cfg(feature = "aws")]
pub mod aws;
pub mod base;
pub mod common;
pub mod filesystem;
pub mod github;
pub mod gitlab;
pub mod http_util;
pub mod kubernetes;
pub mod vault;

#[cfg(test)]
pub mod test_support;
