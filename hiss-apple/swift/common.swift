// Shared by every shim file: the status codes, one numbering for all of them, and the helpers both algorithms use.

import CryptoKit
import Darwin
import Foundation

let OK: Int32 = 0
let OS_TOO_OLD: Int32 = 1
let NO_ENCLAVE: Int32 = 2
let BAD_ARGUMENT: Int32 = 3
let BUFFER_TOO_SMALL: Int32 = 4
let ACCESS_CONTROL: Int32 = 5
let GENERATE_FAILED: Int32 = 6
let KEY_REJECTED: Int32 = 7
let DECAPSULATE_FAILED: Int32 = 8
let BAD_SECRET_LENGTH: Int32 = 9
let BAD_PUBLIC_KEY_LENGTH: Int32 = 10
let SIGN_FAILED: Int32 = 11
let BAD_SIGNATURE_LENGTH: Int32 = 12
let BAD_CONTEXT_LENGTH: Int32 = 13
let BAD_ACCESS_FLAGS: Int32 = 14
let OWNER_CHECK_CANCELED: Int32 = 15
let OWNER_CHECK_FAILED: Int32 = 16
let OWNER_CHECK_UNAVAILABLE: Int32 = 17

func detailCode(_ error: Error) -> Int64 {
    if let ck = error as? CryptoKitError, case .underlyingCoreCryptoError(let code) = ck {
        return Int64(code)
    }
    return Int64((error as NSError).code)
}

// CryptoKit reports a missing or unreachable Secure Enclave with this error; map it to NO_ENCLAVE.
func isNoSecureEnclave(_ error: Error) -> Bool {
    let ns = error as NSError
    return ns.domain == "CryptoKit.CryptoTokenKitError" && ns.code == 1
}

func sysctlInt(_ name: String) -> Int64 {
    var value: Int64 = 0
    var size = MemoryLayout<Int64>.size
    if sysctlbyname(name, &value, &size, nil, 0) != 0 { return 0 }
    if size == MemoryLayout<Int32>.size {
        return Int64(Int32(truncatingIfNeeded: value))
    }
    return value
}

@_cdecl("hiss_apple_enclave_expected")
public func hiss_apple_enclave_expected() -> Int32 {
    #if targetEnvironment(simulator) || targetEnvironment(macCatalyst)
    return 0
    #else
    if sysctlInt("kern.hv_vmm_present") != 0 { return 0 }
    #if os(macOS) && !arch(arm64)
    if sysctlInt("hw.optional.arm64") != 1 { return 0 }
    #endif
    return 1
    #endif
}
