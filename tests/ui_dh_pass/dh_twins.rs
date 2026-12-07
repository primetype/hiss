// Compiling twins of the `tests/ui_dh` compile-fail cases: each failing
// shape, minimally repaired, compiles — so a failure there is the rule's,
// not an unrelated typo's.

// rule4_responder_es_without_ee twin: the responder's `ee` (and `se`)
// before its payload — Noise's KK. Also the order_premessage_responder_first
// twin: the initiator's pre-message above the responder's.
hiss::noise! {
    pub KK<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e, es, ss
        <- e, ee, se
    }
}

// rule4_responder_ss_without_se twin: `se` alongside the responder's `ss`.
hiss::noise! {
    pub KKss<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e, es
        <- e, ee, se, ss [8]
    }
}

// rule4_initiator_payload twin: `ee` before the initiator's msg-3 payload.
hiss::noise! {
    pub KKee<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e
        <- e, ee, se
        -> es
    }
}

// rule4_initiator_transport twin: Noise's KN.
hiss::noise! {
    pub KNee {
        -> s
        ...
        -> e
        <- e, ee, se
    }
}

// rule93_responder_payload twin: the responder sends `e` — Noise's NNpsk2
// shape, payload kept.
hiss::noise! {
    pub NNpsk2<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> e
        <- e, ee, psk [64]
    }
}

// rule93_static_before_e twin: the initiator's `e` before its `s`.
hiss::noise! {
    pub INpsk0 {
        -> psk, e, s
        <- e, ee, se
    }
}

// rule93_transport twin: the responder sends `e` before the psk.
hiss::noise! {
    pub ResponderE {
        -> e
        <- e, s
        -> psk
    }
}

// order_first_message_from_responder twin: the same one-way handshake in
// canonical form (Noise §7.2: arrows reversed, `se` written `es`) — Noise's N.
hiss::noise! {
    pub RevCanonical<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Sha256> {
        <- s
        ...
        -> e, es
    }
}

// order_not_alternating twin: the initiator sends its `s` on its next turn,
// after the responder's — Noise's XN.
hiss::noise! {
    pub XNsplit {
        -> e
        <- e, ee
        -> s, se
    }
}

// structure_dh_before_static and structure_resent_static twin: the
// responder's static declared as a pre-message, and sent once — Noise's NK.
hiss::noise! {
    pub NKpre<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        <- s
        ...
        -> e, es
        <- e, ee
    }
}

// structure_dh_before_ephemeral twin: the initiator's `e` ahead of its `es`.
hiss::noise! {
    pub EThenEs {
        <- s
        ...
        -> e, es
        <- e, ee
    }
}

// structure_never_keyed twin: `ee` keys the cipher — Noise's NN.
hiss::noise! {
    pub NNkeyed<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> e
        <- e, ee
    }
}

// rule8_message_too_long twin: the largest payload that fits, the message
// exactly 65535 bytes.
hiss::noise! {
    pub NBig<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        <- s
        ...
        -> e, es [65487]
    }
}

fn main() {
    assert_eq!(NBig::MSG1_SIZE, 65535);
}
