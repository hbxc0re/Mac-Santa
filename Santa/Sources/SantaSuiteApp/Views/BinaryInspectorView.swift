import SantaCore
import SwiftUI
import UniformTypeIdentifiers

struct BinaryInspectorView: View {
    @Bindable var state: SantaSuiteState
    @State private var manualPath: String = "/System/Applications/Calculator.app"
    @State private var isDropTargeted = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Binary & Code-Signing Inspector")
                            .font(.title.bold())
                        Text("Inspect Mach-O binaries or .app bundles for SHA-256, CDHash, TeamID, SigningID, and X.509 certificates.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        state.pickAndInspectBinary()
                    } label: {
                        Label("Choose File or .app…", systemImage: "folder")
                    }
                }

                dropZone

                HStack(spacing: 10) {
                    TextField("Path to binary or .app bundle", text: $manualPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                    Button("Inspect") {
                        Task { await state.inspectBinary(at: manualPath) }
                    }
                    .buttonStyle(.borderedProminent)
                }

                if let err = state.inspectionError {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .padding(10)
                        .background(.red.opacity(0.1))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                if let result = state.latestInspection {
                    inspectionCard(result)
                }
            }
            .padding(24)
        }
        .navigationTitle("Binary Inspector")
    }

    private var dropZone: some View {
        VStack(spacing: 8) {
            Image(systemName: "arrow.down.doc.fill")
                .font(.system(size: 32))
                .foregroundStyle(isDropTargeted ? .blue : .secondary)
            Text("Drop a macOS .app bundle, executable, or script here")
                .font(.headline)
            Text("Computes real cryptographic hashes and code-signing identity via macOS Security.framework")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(
                    isDropTargeted ? Color.blue : Color.secondary.opacity(0.35),
                    style: StrokeStyle(lineWidth: 2, dash: [6, 4])
                )
                .background(isDropTargeted ? Color.blue.opacity(0.08) : Color.clear)
        )
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            guard let provider = providers.first else { return false }
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                guard let data = item as? Data,
                      let url = URL(dataRepresentation: data, relativeTo: nil)
                else { return }
                Task { @MainActor in
                    manualPath = url.path
                    await state.inspectBinary(at: url.path)
                }
            }
            return true
        }
    }

    @ViewBuilder
    private func inspectionCard(_ result: BinaryInspectionResult) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(result.bundleName.isEmpty ? result.fileName : "\(result.bundleName) (\(result.fileName))")
                            .font(.title3.bold())
                        Text(result.executablePath)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(result.isCodeSigned ? (result.isAdHocSigned ? "Ad-Hoc Signed" : "Signed") : "Unsigned")
                        .font(.caption.bold())
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(result.isCodeSigned && !result.isAdHocSigned ? Color.green.opacity(0.18) : Color.orange.opacity(0.18))
                        .foregroundStyle(result.isCodeSigned && !result.isAdHocSigned ? .green : .orange)
                        .clipShape(Capsule())
                }

                Divider()

                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                    IdentityRow(label: "SHA-256", value: result.sha256) {
                        state.copyToPasteboard(result.sha256, label: "SHA-256")
                    }
                    IdentityRow(label: "CDHash", value: result.cdHash.isEmpty ? "—" : result.cdHash) {
                        state.copyToPasteboard(result.cdHash, label: "CDHash")
                    }
                    IdentityRow(label: "Team ID", value: result.teamID.isEmpty ? "—" : result.teamID) {
                        state.copyToPasteboard(result.teamID, label: "Team ID")
                    }
                    IdentityRow(label: "Signing ID", value: result.qualifiedSigningID.isEmpty ? "—" : result.qualifiedSigningID) {
                        state.copyToPasteboard(result.qualifiedSigningID, label: "Signing ID")
                    }
                    GridRow {
                        Text("Architectures").foregroundStyle(.secondary)
                        Text(result.architectures.joined(separator: ", "))
                    }
                    GridRow {
                        Text("Size").foregroundStyle(.secondary)
                        Text(ByteCountFormatter.string(fromByteCount: Int64(result.fileSize), countStyle: .file))
                    }
                }
                .font(.callout)

                if !result.certificates.isEmpty {
                    Divider()
                    Text("Signing Certificate Chain")
                        .font(.headline)
                    ForEach(result.certificates) { cert in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(cert.commonName)
                                .font(.subheadline.bold())
                            if !cert.organization.isEmpty {
                                Text("Org: \(cert.organization)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Text("SHA-256: \(cert.sha256)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }

                if !result.notes.isEmpty {
                    ForEach(result.notes, id: \.self) { note in
                        Text("Note: \(note)")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }

                Divider()

                Text("Quick Rule Actions")
                    .font(.headline)

                HStack(spacing: 10) {
                    Button("Allow Binary SHA-256") {
                        Task { await state.createRuleFromInspection(result, ruleType: .binary, policy: .allowlist) }
                    }
                    .buttonStyle(.borderedProminent)

                    Button("Block Binary SHA-256") {
                        Task { await state.createRuleFromInspection(result, ruleType: .binary, policy: .blocklist) }
                    }
                    .tint(.red)
                    .buttonStyle(.bordered)

                    if !result.teamID.isEmpty {
                        Button("Allow TeamID (\(result.teamID))") {
                            Task { await state.createRuleFromInspection(result, ruleType: .teamID, policy: .allowlist) }
                        }
                    }

                    if !result.qualifiedSigningID.isEmpty {
                        Button("Allow SigningID") {
                            Task { await state.createRuleFromInspection(result, ruleType: .signingID, policy: .allowlist) }
                        }
                    }

                    if let leafCert = result.certificates.first, !leafCert.sha256.isEmpty {
                        Button("Allow Leaf Cert") {
                            Task { await state.createRuleFromInspection(result, ruleType: .certificate, policy: .allowlist) }
                        }
                    }
                }

                if let fileInfoJSON = state.latestSantactlFileInfoJSON {
                    Divider()
                    Text("santactl fileinfo --json")
                        .font(.headline)
                    ScrollView {
                        Text(fileInfoJSON)
                            .font(.caption.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                    .frame(maxHeight: 160)
                }
            }
            .padding(8)
        }
    }
}

private struct IdentityRow: View {
    let label: String
    let value: String
    let onCopy: () -> Void

    var body: some View {
        GridRow {
            Text(label)
                .foregroundStyle(.secondary)
            HStack {
                Text(value)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                if value != "—" {
                    Button {
                        onCopy()
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                    .help("Copy \(label)")
                }
            }
        }
    }
}
