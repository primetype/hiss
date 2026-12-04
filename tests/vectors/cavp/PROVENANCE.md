# NIST CAVP ECC CDH primitive vectors (vendored excerpt)

These are the P-384 and P-521 sections of NIST's Cryptographic Algorithm
Validation Program known-answer file for the ECC CDH primitive
(SP 800-56A §5.7.1.2), vendored so the test suite is hermetic.

- **Source:** <https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/components/ecccdhtestvectors.zip>
  (sha256 `5fff092551f2d72e89a3d9362711878708f9a14b502f0dfae819649105b0ea39`),
  member `KAS_ECC_CDH_PrimitiveTest.txt` (CAVS 14.1, generated 2012-11-19;
  sha256 `456068d3f8aad8ac62a03d19ed3173f00ad51f42b51aeab4753c20f30c01cf23`).
- **License:** a work of the US Government (NIST), not subject to copyright
  in the United States.

## Files

| File | Taken from the member | Vectors | sha256 |
|------|-----------------------|---------|--------|
| `KAS_ECC_CDH_PrimitiveTest_P-384.txt` | lines 1–5 (the four header comment lines and the blank line after them), then lines 615–815 (`[P-384]`) | 25 | `c0b502f6be11e89095dcf7b94b844234894fb4fce32709c0bb46a744ac70c0cc` |
| `KAS_ECC_CDH_PrimitiveTest_P-521.txt` | lines 1–5, then lines 818–1018 (`[P-521]`) | 25 | `e742f161c9c32cb23ae3b32fdf398b855db380963a9424e0a932b2bc6468754b` |

Line numbers are those of the member. The only transformation is line
endings: the member uses CRLF, these files use LF. Every other byte of the
copied lines is unchanged — including the P-521 values, which the file
writes as 68 bytes (two leading zero bytes) and `tests/cavp_ecc_cdh.rs`
narrows to 66.

Each vector gives the peer's public point (`QCAVSx`, `QCAVSy`), the private
scalar (`dIUT`), its public point (`QIUTx`, `QIUTy`) and the shared
x-coordinate (`ZIUT`). The test checks all three things `hiss` computes
from them: the public key, the parse of the peer key, and the shared
secret.
