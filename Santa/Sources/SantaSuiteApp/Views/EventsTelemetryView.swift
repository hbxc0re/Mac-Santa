import SantaCore
import SwiftUI

struct EventsTelemetryView: View {
    @Bindable var state: SantaSuiteState
    @State private var searchText = ""
    @State private var onlyDenied = false

    private var filteredEvents: [SantaEvent] {
        state.events.filter { event in
            if onlyDenied && !event.decision.uppercased().contains("DENY") && !event.decision.uppercased().contains("BLOCK") {
                return false
            }
            if searchText.isEmpty { return true }
            let q = searchText.lowercased()
            return event.fileName.lowercased().contains(q)
                || event.filePath.lowercased().contains(q)
                || event.fileSHA256.lowercased().contains(q)
                || event.teamID.lowercased().contains(q)
                || event.signingID.lowercased().contains(q)
                || event.machineID.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                TextField("Filter events by binary, path, SHA-256, TeamID, or host…", text: $searchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 360)

                Toggle("Blocked / Denied Only", isOn: $onlyDenied)

                Spacer()

                Button("Run Loopback Sync Test") {
                    Task { await state.runLoopbackSyncTest() }
                }

                Button("Clear Events", role: .destructive) {
                    Task {
                        await state.store.clearEvents()
                        await state.reloadFromStore()
                    }
                }
                .disabled(state.events.isEmpty)
            }
            .padding(14)

            Divider()

            if filteredEvents.isEmpty {
                ContentUnavailableView(
                    "No Telemetry Events Yet",
                    systemImage: "waveform.path.ecg",
                    description: Text("Events uploaded via /eventupload/<machine_id> appear here. Click 'Run Loopback Sync Test' to test the live local sync server.")
                )
            } else {
                List(filteredEvents) { event in
                    eventRow(event)
                }
            }
        }
        .navigationTitle("Events & Telemetry")
    }

    private func eventRow(_ event: SantaEvent) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(event.decision)
                        .font(.caption.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(decisionColor(event.decision).opacity(0.18))
                        .foregroundStyle(decisionColor(event.decision))
                        .clipShape(RoundedRectangle(cornerRadius: 4))

                    Text(event.fileName)
                        .font(.headline)

                    Text("on \(event.machineID)")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Spacer()

                    Text(event.executionTime, format: .dateTime.hour().minute().second())
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Text(event.filePath)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)

                HStack(spacing: 12) {
                    if !event.fileSHA256.isEmpty {
                        Text("SHA256: \(event.fileSHA256.prefix(16))…")
                    }
                    if !event.teamID.isEmpty {
                        Text("TeamID: \(event.teamID)")
                    }
                    if !event.signingID.isEmpty {
                        Text("SigningID: \(event.signingID)")
                    }
                    if !event.executingUser.isEmpty {
                        Text("User: \(event.executingUser)")
                    }
                }
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
            }

            Menu("Create Rule") {
                if !event.fileSHA256.isEmpty {
                    Button("Allow Binary SHA-256") {
                        Task {
                            await state.saveRule(SantaRule(
                                ruleType: .binary,
                                policy: .allowlist,
                                identifier: event.fileSHA256,
                                comment: "Allowed from event: \(event.fileName)"
                            ))
                        }
                    }
                    Button("Block Binary SHA-256") {
                        Task {
                            await state.saveRule(SantaRule(
                                ruleType: .binary,
                                policy: .blocklist,
                                identifier: event.fileSHA256,
                                customMsg: "Blocked \(event.fileName) via telemetry review.",
                                comment: "Blocked from event"
                            ))
                        }
                    }
                }
                if !event.teamID.isEmpty {
                    Button("Allow TeamID (\(event.teamID))") {
                        Task {
                            await state.saveRule(SantaRule(
                                ruleType: .teamID,
                                policy: .allowlist,
                                identifier: event.teamID,
                                comment: "Allowed TeamID from event: \(event.fileName)"
                            ))
                        }
                    }
                }
            }
            .frame(width: 120)
        }
        .padding(.vertical, 4)
    }

    private func decisionColor(_ decision: String) -> Color {
        let upper = decision.uppercased()
        if upper.contains("DENY") || upper.contains("BLOCK") { return .red }
        if upper.contains("ALLOW") { return .green }
        return .orange
    }
}
