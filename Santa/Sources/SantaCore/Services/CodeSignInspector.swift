import CryptoKit
import Foundation
import MachO
import Security

public enum BinaryInspectorError: LocalizedError, Sendable {
    case fileNotFound(String)
    case unreadableExecutable(String)

    public var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "Path does not exist: \(path)"
        case .unreadableExecutable(let path):
            return "Could not resolve an executable file at: \(path)"
        }
    }
}

public struct CodeSignInspector: Sendable {
    public init() {}

    public func inspect(path: String) throws -> BinaryInspectionResult {
        let expandedPath = (path as NSString).expandingTildeInPath
        let inputURL = URL(fileURLWithPath: expandedPath).standardizedFileURL

        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: inputURL.path, isDirectory: &isDir) else {
            throw BinaryInspectorError.fileNotFound(inputURL.path)
        }

        let bundle = Bundle(url: inputURL)
        let executableURL: URL
        if isDir.boolValue {
            if let bundleExec = bundle?.executableURL {
                executableURL = bundleExec
            } else {
                throw BinaryInspectorError.unreadableExecutable(inputURL.path)
            }
        } else {
            executableURL = inputURL
        }

        let attrs = try FileManager.default.attributesOfItem(atPath: executableURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let sha256 = try computeSHA256(url: executableURL)
        let architectures = detectArchitectures(url: executableURL)

        var bundleID = bundle?.bundleIdentifier ?? ""
        var bundleName = (bundle?.infoDictionary?["CFBundleName"] as? String)
            ?? (bundle?.infoDictionary?["CFBundleDisplayName"] as? String)
            ?? ""
        var bundleVersion = (bundle?.infoDictionary?["CFBundleShortVersionString"] as? String)
            ?? (bundle?.infoDictionary?["CFBundleVersion"] as? String)
            ?? ""

        // If a binary inside a .app was dropped directly, try resolving parent bundle metadata.
        if bundleID.isEmpty, let enclosingBundle = findEnclosingAppBundle(for: executableURL) {
            bundleID = enclosingBundle.bundleIdentifier ?? ""
            bundleName = (enclosingBundle.infoDictionary?["CFBundleName"] as? String) ?? bundleName
            bundleVersion = (enclosingBundle.infoDictionary?["CFBundleShortVersionString"] as? String)
                ?? (enclosingBundle.infoDictionary?["CFBundleVersion"] as? String)
                ?? bundleVersion
        }

        var isCodeSigned = false
        var isAdHocSigned = false
        var teamID = ""
        var signingID = ""
        var cdHash = ""
        var certificates: [CertificateDetail] = []
        var notes: [String] = []

        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(executableURL as CFURL, [], &staticCode)
        if createStatus == errSecSuccess, let staticCode {
            var infoCF: CFDictionary?
            let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
            let infoStatus = SecCodeCopySigningInformation(staticCode, flags, &infoCF)
            if infoStatus == errSecSuccess, let info = infoCF as? [String: Any] {
                if let identifier = info[kSecCodeInfoIdentifier as String] as? String {
                    signingID = identifier
                    isCodeSigned = true
                }
                if let team = info[kSecCodeInfoTeamIdentifier as String] as? String {
                    teamID = team
                }
                if let rawFlags = info[kSecCodeInfoFlags as String] as? UInt32 {
                    isAdHocSigned = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
                }
                if let cdHashes = info[kSecCodeInfoCdHashes as String] as? [Data], let first = cdHashes.first {
                    cdHash = first.map { String(format: "%02x", $0) }.joined()
                } else if let uniqueData = info[kSecCodeInfoUnique as String] as? Data {
                    cdHash = uniqueData.map { String(format: "%02x", $0) }.joined()
                }
                if let secCerts = info[kSecCodeInfoCertificates as String] as? [SecCertificate] {
                    certificates = secCerts.map { parseCertificate($0) }
                }
            } else {
                notes.append("No embedded code signature found (SecCodeCopySigningInformation status \(infoStatus)).")
            }
        } else {
            notes.append("SecStaticCodeCreateWithPath returned status \(createStatus).")
        }

        if isAdHocSigned {
            notes.append("Binary is ad-hoc signed; TeamID is empty and CDHash or Binary SHA-256 rules are recommended.")
        }

        return BinaryInspectionResult(
            inputPath: inputURL.path,
            executablePath: executableURL.path,
            fileName: executableURL.lastPathComponent,
            fileSize: fileSize,
            sha256: sha256,
            cdHash: cdHash,
            isCodeSigned: isCodeSigned,
            isAdHocSigned: isAdHocSigned,
            teamID: teamID,
            signingID: signingID,
            bundleID: bundleID,
            bundleName: bundleName,
            bundleVersion: bundleVersion,
            architectures: architectures,
            certificates: certificates,
            sourceEngine: "macOS Security.framework + CryptoKit",
            notes: notes
        )
    }

    private func findEnclosingAppBundle(for url: URL) -> Bundle? {
        var current = url.deletingLastPathComponent()
        while current.path != "/" {
            if current.pathExtension == "app", let bundle = Bundle(url: current) {
                return bundle
            }
            let next = current.deletingLastPathComponent()
            if next == current { break }
            current = next
        }
        return nil
    }

    private func computeSHA256(url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 1024 * 1024) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private func parseCertificate(_ cert: SecCertificate) -> CertificateDetail {
        let derData = SecCertificateCopyData(cert) as Data
        let certSHA256 = SHA256.hash(data: derData).map { String(format: "%02x", $0) }.joined()
        let commonName = (SecCertificateCopySubjectSummary(cert) as String?) ?? "Unknown Certificate"

        var org = ""
        var ou = ""
        var validFrom: Date?
        var validUntil: Date?

        let keys = [
            kSecOIDX509V1SubjectName,
            kSecOIDX509V1ValidityNotBefore,
            kSecOIDX509V1ValidityNotAfter
        ] as CFArray

        if let values = SecCertificateCopyValues(cert, keys, nil) as? [String: Any] {
            if let subjectDict = values[kSecOIDX509V1SubjectName as String] as? [String: Any],
               let subjectItems = subjectDict[kSecPropertyKeyValue as String] as? [[String: Any]] {
                for item in subjectItems {
                    let label = item[kSecPropertyKeyLabel as String] as? String ?? ""
                    let val = item[kSecPropertyKeyValue as String] as? String ?? ""
                    if label == (kSecOIDOrganizationName as String) {
                        org = val
                    } else if label == (kSecOIDOrganizationalUnitName as String) {
                        ou = val
                    }
                }
            }
            if let notBefore = values[kSecOIDX509V1ValidityNotBefore as String] as? [String: Any],
               let num = notBefore[kSecPropertyKeyValue as String] as? NSNumber {
                validFrom = Date(timeIntervalSinceReferenceDate: num.doubleValue)
            }
            if let notAfter = values[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any],
               let num = notAfter[kSecPropertyKeyValue as String] as? NSNumber {
                validUntil = Date(timeIntervalSinceReferenceDate: num.doubleValue)
            }
        }

        return CertificateDetail(
            commonName: commonName,
            organization: org,
            organizationalUnit: ou,
            sha256: certSHA256,
            validFrom: validFrom,
            validUntil: validUntil
        )
    }

    private func detectArchitectures(url: URL) -> [String] {
        guard let handle = try? FileHandle(forReadingFrom: url),
              let header = try? handle.read(upToCount: 4096)
        else {
            return []
        }
        defer { try? handle.close() }
        guard header.count >= 8 else { return [] }

        let magic = header.withUnsafeBytes { $0.load(as: UInt32.self) }
        if magic == FAT_CIGAM || magic == FAT_MAGIC {
            let isSwapped = (magic == FAT_CIGAM)
            let countRaw = header.withUnsafeBytes { $0.load(fromByteOffset: 4, as: UInt32.self) }
            let count = Int(isSwapped ? countRaw.byteSwapped : countRaw)
            var archs: [String] = []
            for idx in 0..<min(count, 8) {
                let offset = 8 + idx * MemoryLayout<fat_arch>.size
                guard offset + 8 <= header.count else { break }
                let cpuRaw = header.withUnsafeBytes { $0.load(fromByteOffset: offset, as: Int32.self) }
                let cpu = isSwapped ? cpuRaw.byteSwapped : cpuRaw
                archs.append(cpuName(cpu))
            }
            return archs.isEmpty ? ["Universal Mach-O"] : archs
        }

        if magic == MH_MAGIC_64 || magic == MH_CIGAM_64 || magic == MH_MAGIC || magic == MH_CIGAM {
            let isSwapped = (magic == MH_CIGAM_64 || magic == MH_CIGAM)
            let cpuRaw = header.withUnsafeBytes { $0.load(fromByteOffset: 4, as: Int32.self) }
            let cpu = isSwapped ? cpuRaw.byteSwapped : cpuRaw
            return [cpuName(cpu)]
        }

        if let textPrefix = String(data: header.prefix(2), encoding: .utf8), textPrefix == "#!" {
            return ["Script (#!)"]
        }

        return ["Non-Mach-O"]
    }

    private func cpuName(_ cpuType: cpu_type_t) -> String {
        switch cpuType {
        case CPU_TYPE_ARM64: return "arm64"
        case CPU_TYPE_ARM64_32: return "arm64_32"
        case CPU_TYPE_X86_64: return "x86_64"
        case CPU_TYPE_X86: return "x86"
        default: return "cpu(\(cpuType))"
        }
    }
}
