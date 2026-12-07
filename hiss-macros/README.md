# hiss-macros

Proc-macro companion to the [`hiss`](https://crates.io/crates/hiss) crate:
the `noise!` macro turns a Noise handshake pattern — written in the exact
notation of the [Noise specification](https://noiseprotocol.org/noise.html),
plus PQNoise's `ekem` / `skem` tokens for post-quantum handshakes over
ML-KEM — into a pair of documented, sans-io, type-state handshake state
machines with compile-time message sizes.

Do not depend on this crate directly. `hiss` requires it and re-exports the
macro as `hiss::noise!` — there is no feature to enable.

```rust
use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};

hiss::noise! {
    /// Enrolment channel between a device and the server it was enrolled with.
    pub Ceremony as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s, psk
        <- ekem, skem
    }
}
```

`pqIKpsk1` is an extension the PQNoise paper does not define, and it has no
security proof; see
[`docs/pqnoise.md`](https://github.com/primetype/hiss/blob/main/docs/pqnoise.md)
in `hiss`.

## License

Licensed under either of [Apache License, Version 2.0](../LICENSE-APACHE)
or [MIT license](../LICENSE-MIT) at your option.
