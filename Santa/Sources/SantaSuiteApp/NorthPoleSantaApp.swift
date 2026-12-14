import AppKit
import SantaCore
import SwiftUI

@main
struct NorthPoleSantaApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var state = SantaSuiteState()

    var body: some Scene {
        WindowGroup("North Pole Security Santa Suite") {
            ContentView(state: state)
                .frame(minWidth: 1020, minHeight: 680)
                .task {
                    await state.bootstrap()
                }
        }
        .defaultSize(width: 1180, height: 760)

        MenuBarExtra("Santa Suite", systemImage: menuBarIcon) {
            VStack(alignment: .leading, spacing: 8) {
                Text("North Pole Security Santa")
                    .font(.headline)
                Text("Policy Mode: \(state.profile.clientMode.displayName)")
                    .font(.subheadline)
                Text(syncSummaryText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Divider()
                Button("Open Control Center") {
                    NSApp.activate(ignoringOtherApps: true)
                    NSApp.windows.first?.makeKeyAndOrderFront(nil)
                }
                Button("Inspect Binary…") {
                    NSApp.activate(ignoringOtherApps: true)
                    state.selectedSection = .inspector
                    state.pickAndInspectBinary()
                }
                Button(isServerRunning ? "Stop Local Sync Server" : "Start Local Sync Server") {
                    Task {
                        if isServerRunning {
                            await state.stopSyncServer()
                        } else {
                            await state.startSyncServer()
                        }
                    }
                }
                Divider()
                Button("Quit Santa Suite") {
                    NSApp.terminate(nil)
                }
            }
            .padding(8)
        }
    }

    private var isServerRunning: Bool {
        if case .running = state.syncServerState { return true }
        return false
    }

    private var menuBarIcon: String {
        switch state.profile.clientMode {
        case .monitor: return "shield.lefthalf.filled"
        case .lockdown: return "lock.shield.fill"
        case .standalone: return "hand.raised.shield.fill"
        }
    }

    private var syncSummaryText: String {
        switch state.syncServerState {
        case .running(let port):
            return "Sync Server: Running on :\(port)"
        case .starting:
            return "Sync Server: Starting…"
        case .stopped:
            return "Sync Server: Stopped"
        case .failed(let msg):
            return "Sync Server Error: \(msg)"
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

struct ContentView: View {
    @Bindable var state: SantaSuiteState

    var body: some View {
        NavigationSplitView {
            List(SuiteSection.allCases, selection: $state.selectedSection) { section in
                Label(section.rawValue, systemImage: section.systemImage)
                    .tag(section)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 225, max: 260)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Divider()
                    HStack(spacing: 8) {
                        Circle()
                            .fill(serverStatusColor)
                            .frame(width: 8, height: 8)
                        Text(serverStatusLabel)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    HStack(spacing: 8) {
                        Circle()
                            .fill(state.runtimeStatus.isInstalled ? .green : .orange)
                            .frame(width: 8, height: 8)
                        Text(state.runtimeStatus.isInstalled ? "santactl detected" : "santactl not installed")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
            }
        } detail: {
            VStack(spacing: 0) {
                if let banner = state.bannerMessage {
                    HStack(spacing: 10) {
                        Image(systemName: "info.circle.fill")
                            .foregroundStyle(.blue)
                        Text(banner)
                            .font(.callout)
                            .lineLimit(2)
                        Spacer()
                        Button("Dismiss") {
                            state.bannerMessage = nil
                        }
                        .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(.quaternary.opacity(0.45))
                    Divider()
                }

                Group {
                    switch state.selectedSection {
                    case .overview:
                        OverviewView(state: state)
                    case .inspector:
                        BinaryInspectorView(state: state)
                    case .rules:
                        RulesManagementView(state: state)
                    case .faa:
                        FileAccessPolicyView(state: state)
                    case .events:
                        EventsTelemetryView(state: state)
                    case .syncAndProfiles:
                        SyncAndProfilesView(state: state)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var serverStatusColor: Color {
        switch state.syncServerState {
        case .running: return .green
        case .starting: return .yellow
        case .stopped: return .gray
        case .failed: return .red
        }
    }

    private var serverStatusLabel: String {
        switch state.syncServerState {
        case .running(let port): return "Sync Server :\(port)"
        case .starting: return "Sync Server starting"
        case .stopped: return "Sync Server stopped"
        case .failed: return "Sync Server error"
        }
    }
}
