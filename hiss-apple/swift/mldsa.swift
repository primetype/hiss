// ML-DSA-87 and ML-DSA-65 keys in the Secure Enclave. Every exported function returns an Int32 status and never throws. Blobs, messages and contexts are passed to CryptoKit as Data. Argument checks run before any CryptoKit call, and the context is always passed explicitly.

import CryptoKit
import Foundation
import Security

private let MAX_CONTEXT = 255

private func publicKeyLength(_ set: Int32) -> Int? {
    switch set {
    case 87: return 2592
    case 65: return 1952
    default: return nil
    }
}

private func signatureLength(_ set: Int32) -> Int? {
    switch set {
    case 87: return 4627
    case 65: return 3309
    default: return nil
    }
}

// The only access-control flags accepted, compared for equality; Rust computes the same five values.
private func accessFlags(_ raw: UInt32) -> SecAccessControlCreateFlags? {
    switch raw {
    case 0x4000_0000: return [.privateKeyUsage]
    case 0x4000_0001: return [.privateKeyUsage, .userPresence]
    case 0x4000_0002: return [.privateKeyUsage, .biometryAny]
    case 0x4000_0008: return [.privateKeyUsage, .biometryCurrentSet]
    case 0x4000_0010: return [.privateKeyUsage, .devicePasscode]
    default: return nil
    }
}

private func ownerCheckCode(_ domain: String, _ code: Int) -> Int32? {
    switch (domain, code) {
    case ("com.apple.LocalAuthentication", -2), ("com.apple.LocalAuthentication", -3),
         ("com.apple.LocalAuthentication", -4), ("com.apple.LocalAuthentication", -9),
         ("CryptoTokenKit", -4), (NSOSStatusErrorDomain, -128):
        return OWNER_CHECK_CANCELED
    case ("com.apple.LocalAuthentication", -1), ("CryptoTokenKit", -5), (NSOSStatusErrorDomain, -25293):
        return OWNER_CHECK_FAILED
    case ("com.apple.LocalAuthentication", -5), ("com.apple.LocalAuthentication", -6),
         ("com.apple.LocalAuthentication", -7), ("com.apple.LocalAuthentication", -8),
         ("com.apple.LocalAuthentication", -11), ("com.apple.LocalAuthentication", -12),
         ("com.apple.LocalAuthentication", -13), ("com.apple.LocalAuthentication", -1004),
         ("CryptoTokenKit", -9), (NSOSStatusErrorDomain, -25308):
        return OWNER_CHECK_UNAVAILABLE
    default:
        return nil
    }
}

// The error itself, then its NSUnderlyingErrorKey, one level down.
private func ownerCheckStatus(_ error: Error) -> Int32? {
    let ns = error as NSError
    if let s = ownerCheckCode(ns.domain, ns.code) { return s }
    if let u = ns.userInfo[NSUnderlyingErrorKey] as? NSError { return ownerCheckCode(u.domain, u.code) }
    return nil
}

// Message and context only; never the blob, which the guard requires non-null.
private func messageOrContext(_ p: UnsafePointer<UInt8>?, _ n: Int) -> Data {
    guard n > 0, let p else { return Data() }
    return Data(bytes: p, count: n)
}

@_cdecl("hiss_apple_mldsa_status")
public func hiss_apple_mldsa_status() -> Int32 {
    #if targetEnvironment(simulator)
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    return SecureEnclave.isAvailable ? OK : NO_ENCLAVE
    #endif
}

@_cdecl("hiss_apple_mldsa_generate")
public func hiss_apple_mldsa_generate(
    _ set: Int32, _ accessFlagsRaw: UInt32,
    _ blobOut: UnsafeMutablePointer<UInt8>?, _ blobCap: Int, _ blobLen: UnsafeMutablePointer<Int>?,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ pkLen: Int,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let flags = accessFlags(accessFlagsRaw) else { return BAD_ACCESS_FLAGS }
    guard let blobOut, let blobLen, let pkOut, let detail, blobCap >= 0,
          let wantPk = publicKeyLength(set), pkLen == wantPk else { return BAD_ARGUMENT }
    detail.pointee = 0
    blobLen.pointee = 0
    #if targetEnvironment(simulator)
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    return autoreleasepool { () -> Int32 in
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, flags, &acError)
        else {
            if let e = acError?.takeRetainedValue() { detail.pointee = Int64(CFErrorGetCode(e)) }
            return ACCESS_CONTROL
        }
        let blob: Data
        let pk: Data
        do {
            switch set {
            case 87:
                let key = try SecureEnclave.MLDSA87.PrivateKey(accessControl: access)
                blob = key.dataRepresentation
                pk = key.publicKey.rawRepresentation
            case 65:
                let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: access)
                blob = key.dataRepresentation
                pk = key.publicKey.rawRepresentation
            default:
                return BAD_ARGUMENT
            }
        } catch {
            detail.pointee = detailCode(error)
            if let s = ownerCheckStatus(error) { return s }
            if isNoSecureEnclave(error) { return NO_ENCLAVE }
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
    }
    #endif
}

@_cdecl("hiss_apple_mldsa_load")
public func hiss_apple_mldsa_load(
    _ set: Int32,
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ pkOut: UnsafeMutablePointer<UInt8>?, _ pkLen: Int,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let blob, let pkOut, let detail, blobLen > 0,
          let wantPk = publicKeyLength(set), pkLen == wantPk else { return BAD_ARGUMENT }
    detail.pointee = 0
    #if targetEnvironment(simulator)
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    return autoreleasepool { () -> Int32 in
        let data = Data(bytes: blob, count: blobLen)
        let pk: Data
        do {
            switch set {
            case 87:
                pk = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: data).publicKey.rawRepresentation
            case 65:
                pk = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: data).publicKey.rawRepresentation
            default:
                return BAD_ARGUMENT
            }
        } catch {
            detail.pointee = detailCode(error)
            if let s = ownerCheckStatus(error) { return s }
            return isNoSecureEnclave(error) ? NO_ENCLAVE : KEY_REJECTED
        }
        guard pk.count == wantPk else { return BAD_PUBLIC_KEY_LENGTH }
        pk.copyBytes(to: pkOut, count: wantPk)
        return OK
    }
    #endif
}

@_cdecl("hiss_apple_mldsa_sign")
public func hiss_apple_mldsa_sign(
    _ set: Int32,
    _ blob: UnsafePointer<UInt8>?, _ blobLen: Int,
    _ msg: UnsafePointer<UInt8>?, _ msgLen: Int,
    _ ctx: UnsafePointer<UInt8>?, _ ctxLen: Int,
    _ sigOut: UnsafeMutablePointer<UInt8>?, _ sigLen: Int,
    _ detail: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard ctxLen <= MAX_CONTEXT else { return BAD_CONTEXT_LENGTH }
    guard let blob, let sigOut, let detail, blobLen > 0, msgLen >= 0, ctxLen >= 0,
          msgLen == 0 || msg != nil, ctxLen == 0 || ctx != nil,
          let wantSig = signatureLength(set), sigLen == wantSig else { return BAD_ARGUMENT }
    detail.pointee = 0
    #if targetEnvironment(simulator)
    return NO_ENCLAVE
    #else
    guard #available(macOS 26.0, iOS 26.0, *) else { return OS_TOO_OLD }
    return autoreleasepool { () -> Int32 in
        let blobData = Data(bytes: blob, count: blobLen)
        let msgData = messageOrContext(msg, msgLen)
        let ctxData = messageOrContext(ctx, ctxLen)
        let sig: Data
        do {
            switch set {
            case 87:
                let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: blobData)
                do { sig = try key.signature(for: msgData, context: ctxData) } catch {
                    detail.pointee = detailCode(error)
                    if let s = ownerCheckStatus(error) { return s }
                    return isNoSecureEnclave(error) ? NO_ENCLAVE : SIGN_FAILED
                }
            case 65:
                let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: blobData)
                do { sig = try key.signature(for: msgData, context: ctxData) } catch {
                    detail.pointee = detailCode(error)
                    if let s = ownerCheckStatus(error) { return s }
                    return isNoSecureEnclave(error) ? NO_ENCLAVE : SIGN_FAILED
                }
            default:
                return BAD_ARGUMENT
            }
        } catch {
            detail.pointee = detailCode(error)
            if let s = ownerCheckStatus(error) { return s }
            return isNoSecureEnclave(error) ? NO_ENCLAVE : KEY_REJECTED
        }
        guard sig.count == wantSig else {
            detail.pointee = Int64(sig.count)
            return BAD_SIGNATURE_LENGTH
        }
        sig.copyBytes(to: sigOut, count: wantSig)
        return OK
    }
    #endif
}
