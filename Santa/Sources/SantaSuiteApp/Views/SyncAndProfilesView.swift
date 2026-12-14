import SantaCore
import SwiftUI

struct SyncAndProfilesView: View {
    @Bindable var state: SantaSuiteState
    @State private var portText: String = "8444"

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                syncServerCard
                syncLogCard
                profileBuilderCard
            }
            .padding(24)
        }
        .navigationTitle("Sync & Profiles")
        .onAppear {
            portText = String(state.syncServerPort)
        }
    }

    private var syncServerCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Embedded North Pole Santa Sync Server")
                        .font(.title3.bold())
                    Spacer()
                    if case .running = state.syncServerState {
                        Button("Stop Server") {
                            Task { await state.stopSyncServer() }
                        }
                    } else {
                        Button("Start Server") {
                            Task { await state.startSyncServer() }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                Text("Implements /preflight/<machine_id>, /eventupload/<machine_id>, /ruledownload/<machine_id>, and /postflight/<machine_id>.")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                HStack(spacing: 14) {
                    Text("Port:")
                    TextField("8444", text: $portText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 90)
                    Button("Apply Port") {
                        if let port = UInt16(portText), port >= 1024 {
                            Task { await state.updateSyncPort(port) }
                        }
                    }

                    Toggle("Loopback Only (127.0.0.1)", isOn: $state.bindLoopbackOnly)
                    Toggle("Request Clean Sync Next", isOn: Binding(
                        get: { state.cleanSyncNext },
                        set: { val in Task { await state.setCleanSyncNext(val) } }
                    ))
                }

                HStack {
                    Text("SyncBaseURL:")
                        .foregroundStyle(.secondary)
                    Text("http://127.0.0.1:\(state.syncServerPort)/api/santa")
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                    Button("Copy") {
                        state.copyToPasteboard("http://127.0.0.1:\(state.syncServerPort)/api/santa", label: "SyncBaseURL")
                    }
                    .buttonStyle(.borderless)
                    Spacer()
                    Button("Run 4-Stage Loopback Sync") {
                        Task { await state.runLoopbackSyncTest() }
                    }
                }
            }
            .padding(8)
        }
    }

    private var syncLogCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Sync Protocol Request Log")
                        .font(.headline)
                    Spacer()
                    Button("Clear Log") {
                        Task {
                            await state.store.clearSyncLogs()
                            await state.reloadFromStore()
                        }
                    }
                    .disabled(state.syncLogs.isEmpty)
                }

                if state.syncLogs.isEmpty {
                    Text("No sync protocol requests recorded yet.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(state.syncLogs.prefix(25)) { log in
                        HStack(spacing: 10) {
                            Text(log.timestamp, format: .dateTime.hour().minute().second())
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Text(log.stage.rawValue)
                                .font(.caption.bold())
                                .frame(width: 95, alignment: .leading)
                            Text(log.machineID)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Text(log.summary)
                                .font(.caption)
                            Spacer()
                            Text("\(log.statusCode)")
                                .font(.caption.monospaced())
                                .foregroundStyle(log.statusCode == 200 ? .green : .red)
                        }
                        Divider()
                    }
                }
            }
            .padding(8)
        }
    }

    private var profileBuilderCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("MDM Configuration Profile Builder (.mobileconfig)")
                        .font(.title3.bold())
                    Spacer()
                    Button("Copy XML") {
                        state.copyToPasteboard(state.mobileConfigXMLPreview(), label: ".mobileconfig XML")
                    }
                    Button("Export .mobileconfig…") {
                        state.exportMobileConfigPanel()
                    }
                    .buttonStyle(.borderedProminent)
                }

                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                    GridRow {
                        Text("Organization").foregroundStyle(.secondary)
                        TextField("Organization", text: profileBinding(\.organizationName))
                            .textFieldStyle(.roundedBorder)
                    }
                    GridRow {
                        Text("Profile Identifier").foregroundStyle(.secondary)
                        TextField("com.northpolesec.santa.profile", text: profileBinding(\.profileIdentifier))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    GridRow {
                        Text("SyncBaseURL").foregroundStyle(.secondary)
                        TextField("http://127.0.0.1:8444/api/santa", text: profileBinding(\.syncBaseURL))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                    GridRow {
                        Text("Removable Media").foregroundStyle(.secondary)
                        Picker("Removable Media", selection: profileBinding(\.removableMediaAction)) {
                            ForEach(RemovableMediaAction.allCases) { action in
                                Text(action.rawValue).tag(action)
                            }
                        }
                        .frame(width: 180)
                    }
                }

                HStack(spacing: 18) {
                    Toggle("EnableBundles", isOn: profileBinding(\.enableBundles))
                    Toggle("EnableTransitiveRules", isOn: profileBinding(\.enableTransitiveRules))
                    Toggle("FailClosed", isOn: profileBinding(\.failClosed))
                    Toggle("Embed Inline FileAccessPolicy", isOn: profileBinding(\.includeInlineFAA))
                }

                ScrollView {
                    Text(state.mobileConfigXMLPreview())
                        .font(.caption.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(height: 220)
                .padding(8)
                .background(.quaternary.opacity(0.25))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            .padding(8)
        }
    }

    private func profileBinding<T>(_ keyPath: WritableKeyPath<SantaConfigurationProfile, T>) -> Binding<T> {
        Binding(
            get: { state.profile[keyPath: keyPath] },
            set: { newValue in
                var copy = state.profile
                copy[keyPath: keyPath] = newValue
                Task { await state.saveProfile(copy) }
            }
        )
    }
}
