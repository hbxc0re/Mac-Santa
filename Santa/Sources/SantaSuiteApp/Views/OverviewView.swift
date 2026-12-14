import SantaCore
import SwiftUI

struct OverviewView: View {
    @Bindable var state: SantaSuiteState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                headerSection

                LazyVGrid(columns: [
                    GridItem(.flexible(), spacing: 14),
                    GridItem(.flexible(), spacing: 14),
                    GridItem(.flexible(), spacing: 14)
                ], spacing: 14) {
                    MetricCard(
                        title: "Active Policy Mode",
                        value: state.profile.clientMode.displayName,
                        subtitle: state.profile.clientMode.summary,
                        systemImage: modeIcon,
                        tint: modeTint
                    )
                    MetricCard(
                        title: "Managed Rules",
                        value: "\(state.rules.filter(\.enabled).count)",
                        subtitle: "\(state.rules.filter { $0.policy == .allowlist }.count) allow · \(state.rules.filter { $0.policy.isBlocking }.count) block",
                        systemImage: "checklist",
                        tint: .blue
                    )
                    MetricCard(
                        title: "Telemetry Events",
                        value: "\(state.events.count)",
                        subtitle: "\(state.endpoints.count) synced endpoint(s)",
                        systemImage: "waveform.path.ecg",
                        tint: .purple
                    )
                }

                clientModeCard
                santaAgentCard
                endpointsCard
            }
            .padding(24)
        }
        .navigationTitle("Overview")
    }

    private var headerSection: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 4) {
                Text("North Pole Security Santa")
                    .font(.largeTitle.bold())
                Text("Unified macOS Binary Authorization, File Access Policy & Local Sync Suite")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                Task { await state.refreshRuntimeStatus() }
            } label: {
                Label("Refresh Status", systemImage: "arrow.clockwise")
            }
        }
    }

    private var clientModeCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Sync Policy Client Mode")
                        .font(.headline)
                    Spacer()
                    Picker("Client Mode", selection: Binding(
                        get: { state.profile.clientMode },
                        set: { newMode in Task { await state.updateClientMode(newMode) } }
                    )) {
                        ForEach(SantaClientMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 320)
                }
                Text(state.profile.clientMode.summary)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .padding(6)
        }
    }

    private var santaAgentCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(
                        state.runtimeStatus.isInstalled ? "Local Santa Agent Detected" : "Local Santa Agent Not Installed",
                        systemImage: state.runtimeStatus.isInstalled ? "checkmark.seal.fill" : "exclamationmark.triangle.fill"
                    )
                    .font(.headline)
                    .foregroundStyle(state.runtimeStatus.isInstalled ? .green : .orange)

                    Spacer()

                    if state.runtimeStatus.isInstalled {
                        Button("Run santactl sync") {
                            Task { await state.triggerLocalSantactlSync() }
                        }
                    } else {
                        Button("Copy Homebrew Install Command") {
                            state.copyToPasteboard("brew install --cask northpolesec-santa", label: "install command")
                        }
                    }
                }

                if state.runtimeStatus.isInstalled {
                    Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 6) {
                        GridRow {
                            Text("Version:").foregroundStyle(.secondary)
                            Text(state.runtimeStatus.santaVersion)
                        }
                        GridRow {
                            Text("Daemon Mode:").foregroundStyle(.secondary)
                            Text(state.runtimeStatus.clientMode?.displayName ?? "Unknown")
                        }
                        GridRow {
                            Text("Sync Server:").foregroundStyle(.secondary)
                            Text(state.runtimeStatus.syncURL.isEmpty ? "Not configured" : state.runtimeStatus.syncURL)
                        }
                        GridRow {
                            Text("santactl Path:").foregroundStyle(.secondary)
                            Text(state.runtimeStatus.santactlPath ?? "—").font(.system(.body, design: .monospaced))
                        }
                    }
                    .font(.callout)
                } else {
                    Text(
                        "You can inspect any macOS binary/app bundle, author binary & File Access Authorization (FAA) policies, generate signed-ready .mobileconfig profiles, and run the embedded HTTP Sync Server right now. To enforce EndpointSecurity kernel/system-extension blocking on this Mac, install North Pole Security's official signed Santa package (github.com/northpolesec/santa) and point SyncBaseURL to http://127.0.0.1:\(state.syncServerPort)/api/santa."
                    )
                    .font(.callout)
                    .foregroundStyle(.secondary)
                }
            }
            .padding(6)
        }
    }

    private var endpointsCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Synced Endpoints")
                        .font(.headline)
                    Spacer()
                    Button("Run Self-Test Sync") {
                        Task { await state.runLoopbackSyncTest() }
                    }
                }

                if state.endpoints.isEmpty {
                    Text("No endpoints have checked in with the embedded Sync Server yet.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 6)
                } else {
                    ForEach(state.endpoints) { endpoint in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(endpoint.hostname)
                                    .font(.subheadline.bold())
                                Text("\(endpoint.machineID) · \(endpoint.osVersion) · Santa \(endpoint.santaVersion)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(endpoint.clientMode)
                                .font(.caption.monospaced())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(.blue.opacity(0.15))
                                .clipShape(Capsule())
                            Text(endpoint.lastSeen, style: .relative)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Divider()
                    }
                }
            }
            .padding(6)
        }
    }

    private var modeIcon: String {
        switch state.profile.clientMode {
        case .monitor: return "eye.fill"
        case .lockdown: return "lock.fill"
        case .standalone: return "person.badge.shield.checkmark.fill"
        }
    }

    private var modeTint: Color {
        switch state.profile.clientMode {
        case .monitor: return .blue
        case .lockdown: return .red
        case .standalone: return .orange
        }
    }
}

private struct MetricCard: View {
    let title: String
    let value: String
    let subtitle: String
    let systemImage: String
    let tint: Color

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: systemImage)
                        .foregroundStyle(tint)
                    Text(title)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Text(value)
                    .font(.title.bold())
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
    }
}
