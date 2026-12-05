//! Apple-platform key custody for hiss.
//!
//! This crate holds Secure Enclave custody of static ML-KEM keys on macOS and
//! iOS, with a software fallback. It lives in [`mlkem`].
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod mlkem;
