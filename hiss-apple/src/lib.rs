//! Apple-platform key custody for hiss.
//!
//! Today this crate holds one thing: Secure Enclave custody of static ML-KEM
//! keys on macOS and iOS, with a software fallback. It lives in [`mlkem`].
#![warn(missing_docs)]

pub mod mlkem;
