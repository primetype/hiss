// Every exported function returns an Int32 status and never throws. Ciphertexts and blobs are passed to CryptoKit as Data. Argument checks run before any CryptoKit call.

import CryptoKit
import Darwin
import Foundation
import Security

private let OK: Int32 = 0
private let OS_TOO_OLD: Int32 = 1
private let NO_ENCLAVE: Int32 = 2
private let BAD_ARGUMENT: Int32 = 3
private let BUFFER_TOO_SMALL: Int32 = 4
private let ACCESS_CONTROL: Int32 = 5
private let GENERATE_FAILED: Int32 = 6
private let KEY_REJECTED: Int32 = 7
private let DECAPSULATE_FAILED: Int32 = 8
private let BAD_SECRET_LENGTH: Int32 = 9
private let BAD_PUBLIC_KEY_LENGTH: Int32 = 10

private func detailCode(_ error: Error) -> Int64 {
    if let ck = error as? CryptoKitError, case .underlyingCoreCryptoError(let code) = ck {
        return Int64(code)
    }
    return Int64((error as NSError).code)
}

// CryptoKit reports a missing or unreachable Secure Enclave with this error; map it to NO_ENCLAVE.
private func isNoSecureEnclave(_ error: Error) -> Bool {
    let ns = error as NSError
    return ns.domain == "CryptoKit.CryptoTokenKitError" && ns.code == 1
}

private func publicKeyLength(_ set: Int32) -> Int? {
    switch set {
    case 768: return 1184
    case 1024: return 1568
    default: return nil
    }
}

private func ciphertextLength(_ set: Int32) -> Int? {
    switch set {
    case 768: return 1088
    case 1024: return 1568
    default: return nil
    }
}

private func sysctlInt(_ name: String) -> Int64 {
    var value: Int64 = 0
    var size = MemoryLayout<Int64>.size
    if sysctlbyname(name, &value, &size, nil, 0) != 0 { return 0 }
    if size == MemoryLayout<Int32>.size {
        return Int64(Int32(truncatingIfNeeded: value))
    }
    return value
}

@_cdecl("hiss_apple_mlkem_status")
public func hiss_apple_mlkem_status() -> Int32 {
    #if targetEnvironment(simulator)
    // The iOS simulator has no Secure Enclave.
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    return SecureEnclave.isAvailable ? OK : NO_ENCLAVE
    #endif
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

@_cdecl("hiss_apple_mlkem_generate")
public func hiss_apple_mlkem_generate(
    _ set: Int32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCap: Int, _ blobLen: UnsafeMutablePointer<Int>?,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ pkLen: Int,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let blobOut, let blobLen, let pkOut, let detail, blobCap >= 0,
          let wantPk = publicKeyLength(set), pkLen == wantPk else { return BAD_ARGUMENT }
    detail.pointee = 0
    blobLen.pointee = 0
    #if targetEnvironment(simulator)
    // The iOS simulator has no Secure Enclave.
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &acError)
    else {
        if let e = acError?.takeRetainedValue() { detail.pointee = Int64(CFErrorGetCode(e)) }
        return ACCESS_CONTROL
    }
    let blob: Data
    let pk: Data
    do {
        if set == 768 {
            let key = try SecureEnclave.MLKEM768.PrivateKey(accessControl: access)
            blob = key.dataRepresentation
            pk = key.publicKey.rawRepresentation
        } else {
            let key = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: access)
            blob = key.dataRepresentation
            pk = key.publicKey.rawRepresentation
        }
    } catch {
        detail.pointee = detailCode(error)
        if isNoSecureEnclave(error) || !SecureEnclave.isAvailable { return NO_ENCLAVE }
        return GENERATE_FAILED
    }
    guard pk.count == wantPk else { return BAD_PUBLIC_KEY_LENGTH }
    guard blob.count <= blobCap else {
        blobLen.pointee = blob.count
        return BUFFER_TOO_SMALL
    }
    blob.copyBytes(to: blobOut, count: blob.count)
    blobLen.pointee = blob.count
    pk.copyBytes(to: pkOut, count: wantPk)
    return OK
    #endif
}

@_cdecl("hiss_apple_mlkem_load")
public func hiss_apple_mlkem_load(
    _ set: Int32,
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ pkLen: Int,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let blob, let pkOut, let detail, blobLen > 0,
          let wantPk = publicKeyLength(set), pkLen == wantPk else { return BAD_ARGUMENT }
    detail.pointee = 0
    #if targetEnvironment(simulator)
    // The iOS simulator has no Secure Enclave.
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    // The parameter set is chosen by the caller: the Rust key type fixes it, and a stored record's parameter-set byte and checksum are checked before this call.
    let data = Data(bytes: blob, count: blobLen)
    let pk: Data
    do {
        if set == 768 {
            pk = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: data).publicKey.rawRepresentation
        } else {
            pk = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: data).publicKey.rawRepresentation
        }
    } catch {
        detail.pointee = detailCode(error)
        return isNoSecureEnclave(error) ? NO_ENCLAVE : KEY_REJECTED
    }
    guard pk.count == wantPk else { return BAD_PUBLIC_KEY_LENGTH }
    pk.copyBytes(to: pkOut, count: wantPk)
    return OK
    #endif
}

@_cdecl("hiss_apple_mlkem_decapsulate")
public func hiss_apple_mlkem_decapsulate(
    _ set: Int32,
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ ct: UnsafePointer<UInt8>?, _ ctLen: Int,
    _ ssOut: UnsafeMutablePointer<UInt8>?,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let blob, let ct, let ssOut, let detail, blobLen > 0,
          let wantCt = ciphertextLength(set), ctLen == wantCt else { return BAD_ARGUMENT }
    detail.pointee = 0
    #if targetEnvironment(simulator)
    // The iOS simulator has no Secure Enclave.
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    // The parameter set is chosen by the caller: the Rust key type fixes it, and a stored record's parameter-set byte and checksum are checked before this call.
    let blobData = Data(bytes: blob, count: blobLen)
    let ctData = Data(bytes: ct, count: ctLen)
    let ss: SymmetricKey
    do {
        if set == 768 {
            let key = try SecureEnclave.MLKEM768.PrivateKey(dataRepresentation: blobData)
            do { ss = try key.decapsulate(ctData) } catch {
                detail.pointee = detailCode(error)
                return isNoSecureEnclave(error) ? NO_ENCLAVE : DECAPSULATE_FAILED
            }
        } else {
            let key = try SecureEnclave.MLKEM1024.PrivateKey(dataRepresentation: blobData)
            do { ss = try key.decapsulate(ctData) } catch {
                detail.pointee = detailCode(error)
                return isNoSecureEnclave(error) ? NO_ENCLAVE : DECAPSULATE_FAILED
            }
        }
    } catch {
        detail.pointee = detailCode(error)
        return isNoSecureEnclave(error) ? NO_ENCLAVE : KEY_REJECTED
    }
    // CryptoKit must return exactly 32 bytes; any other length is reported as BAD_SECRET_LENGTH.
    var rc = BAD_SECRET_LENGTH
    ss.withUnsafeBytes { raw in
        if raw.count == 32, let base = raw.baseAddress {
            UnsafeMutableRawPointer(ssOut).copyMemory(from: base, byteCount: 32)
            rc = OK
        }
    }
    return rc
    #endif
}
