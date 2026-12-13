//! Apple-platform key custody for hiss.
//!
//! This crate holds Secure Enclave custody of static ML-KEM keys and of
//! ML-DSA signing keys on macOS and iOS, with a software fallback where the
//! caller's policy allows it:
//!
//! - [`mlkem`]: static ML-KEM-768 and ML-KEM-1024 keys, behind a hiss
//!   `KemProvider`.
//! - [`mldsa`]: ML-DSA-87 and ML-DSA-65 signing keys, behind a hiss
//!   `SigningProvider`. ML-DSA-87 is the recommended set; ML-DSA-65 is a
//!   choice for a caller that pairs it with ML-KEM-768.
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod mldsa;
pub mod mlkem;
