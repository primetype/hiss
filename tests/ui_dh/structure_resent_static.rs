// Noise §7.3 rule 2: the responder's static is a pre-message and is sent
// again in msg 2. Reported at the second `s`. Twin: `NKpre` in
// tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub ResentS {
        <- s
        ...
        -> e, es
        <- e, ee, s
    }
}

fn main() {}
