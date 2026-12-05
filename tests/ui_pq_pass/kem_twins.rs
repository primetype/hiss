// Compiling twins of the `tests/ui_pq` compile-fail cases: each failing
// shape, minimally repaired, compiles — so a failure there is the rule's,
// not an unrelated typo's.
use hiss::noise::{ChaChaPoly, MlKem768, Sha256, X25519};

// mixed_families / dh_with_pq_prefix / kem_missing_pq_prefix twin: one
// family, prefix matching it.
hiss::noise! { pub PqNNMarker as "pqNN" { -> e <- ekem } }
hiss::noise! { pub NNMarker { -> e <- e, ee } }
// kem_over_dh_curve / dh_over_kem_curve twins.
hiss::noise! { pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e <- ekem } }
hiss::noise! { pub NN<X25519, ChaChaPoly, Sha256> { -> e <- e, ee } }
// wire_name_invalid twin.
hiss::noise! { pub PqIK as "pqIK" { <- s ... -> skem, e, s <- ekem, skem } }
// kem_alternation / rule1_ekem_without_e / rule5_static_decap_then_payload
// / rule6_token_order twin: the responder answers with an `ekem` on a fresh
// `e`, and the initiator's `skem` precedes its `e`.
hiss::noise! { pub PqNK as "pqNK" { <- s ... -> skem, e <- ekem } }
// rule1_skem_without_static twin.
hiss::noise! { pub PqIN as "pqIN" { -> e, s <- ekem, skem } }
// rule3_double_ekem twin.
hiss::noise! { pub PqXN as "pqXN" { -> e <- ekem -> s <- skem } }
// rule4_unconfirmable_static twin.
hiss::noise! { pub PqNX as "pqNX" { -> e <- ekem, s -> skem } }
// rule5_skem_after_static_decap twin: the initiator's ephemeral first.
// premessage_responder_first twin: `-> s` above `<- s`, same wire name.
hiss::noise! { pub PqKKx as "pqKKx" { -> s <- s ... -> skem, e <- ekem, skem } }
hiss::noise! { pub PqKK as "pqKK" { -> s <- s ... -> skem, e <- ekem, skem } }
// rule5_psk_then_skem twin: psk after own fresh material.
hiss::noise! { pub PqIKpsk1 as "pqIKpsk1" { <- s ... -> skem, e, s, psk <- ekem, skem } }
// rule5_split_without_fresh twin.
hiss::noise! { pub PqKN as "pqKN" { -> s ... -> e <- ekem, skem } }
// rule5_static_after_psk twin: the responder's own `e`, mixed under the
// psk, comes before its `s`.
hiss::noise! { pub PqS as "pqS" { -> psk, e <- e, s -> skem } }
// rule5_static_after_peer_psk_e twin: likewise with the psk at the end.
hiss::noise! { pub PqSpsk3 as "pqSpsk3" { -> e <- e, s -> skem, psk } }
// wire_name_bare_pq / rule3_resent_ephemeral /
// rule3_static_premessage_and_sent twins: a named pattern, one `e` per
// party, the static either pre-known or sent.
hiss::noise! { pub PqNNNamed as "pqNN" { -> e <- ekem } }
hiss::noise! { pub PqNKPre as "pqNK" { <- s ... -> skem, e <- ekem } }
hiss::noise! { pub PqNXSent as "pqNX" { -> e <- ekem, s -> skem } }
// rule3_static_twice_premessage twin: the static pre-known once.
hiss::noise! { pub PqKNOnce as "pqKN" { -> s ... -> e <- ekem, skem } }
// wire_name_lowercase_after_pq / wire_name_pqpq twin: an uppercase pattern
// name after `pq`.
hiss::noise! { pub PqNNUpper as "pqNN" { -> e <- ekem } }
// wire_name_shipped_mismatch twins: a shipped name with its own tokens
// (payloads free), and a different pattern under a name hiss does not ship.
hiss::noise! { pub PqNKShipped as "pqNK"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e [4] <- ekem [2] } }
hiss::noise! { pub PqNKAsOwn as "pqNKx" { <- s ... -> skem, e <- ekem } }
// rule8_message_too_long twin: the largest payload that fits.
hiss::noise! { pub PqNNBig as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e [64351] <- ekem } }

// message_size_family twin.
const KEM: usize = hiss::noise_message_size!(
    curve: MlKem768, cipher: ChaChaPoly, has_psk: false, keyed: false, tokens: [E, Ekem],
);
const DH: usize = hiss::noise_message_size!(
    curve: X25519, cipher: ChaChaPoly, has_psk: false, keyed: false, tokens: [E, Ee],
);

fn main() {
    assert_eq!(PqNNBig::MSG1_SIZE, 65535);
    let _ = (KEM, DH);
}
