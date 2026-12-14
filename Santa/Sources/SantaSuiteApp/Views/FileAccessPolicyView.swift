import SantaCore
import SwiftUI

struct FileAccessPolicyView: View {
    @Bindable var state: SantaSuiteState
    @State private var selectedItemID: UUID?
    @State private var showingNewItemSheet = false
    @State private var newItemName = ""

    private var selectedItemIndex: Int? {
        guard let selectedItemID else { return state.faaPolicy.watchItems.indices.first }
        return state.faaPolicy.watchItems.firstIndex(where: { $0.id == selectedItemID })
    }

    var body: some View {
        HSplitView {
            leftList
                .frame(minWidth: 260, idealWidth: 290, maxWidth: 340)

            rightEditor
                .frame(minWidth: 520, maxWidth: .infinity)
        }
        .navigationTitle("File Access Authorization (FAA)")
        .sheet(isPresented: $showingNewItemSheet) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Add FAA Watch Item")
                    .font(.title3.bold())
                TextField("Watch Item Name (e.g. AWSCredentials)", text: $newItemName)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("Cancel") { showingNewItemSheet = false }
                    Button("Create") {
                        let item = FileAccessWatchItem(
                            name: newItemName.trimmingCharacters(in: .whitespacesAndNewlines),
                            paths: [WatchedPath(path: "/Users/*/.aws/credentials", isPrefix: false)],
                            options: WatchItemOptions(
                                ruleType: .pathsWithAllowedProcesses,
                                auditOnly: true,
                                allowReadAccess: false,
                                blockMessage: "Restricted file access."
                            ),
                            processes: [WatchedProcess(teamID: "EQHXZ8M8AV")]
                        )
                        Task {
                            await state.upsertWatchItem(item)
                            selectedItemID = item.id
                        }
                        newItemName = ""
                        showingNewItemSheet = false
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(newItemName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(20)
            .frame(width: 400)
        }
    }

    private var leftList: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Watch Items")
                    .font(.headline)
                Spacer()
                Button {
                    showingNewItemSheet = true
                } label: {
                    Image(systemName: "plus")
                }
            }
            .padding(12)

            Divider()

            List(selection: $selectedItemID) {
                ForEach(state.faaPolicy.watchItems) { item in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name)
                                .font(.subheadline.bold())
                            Text("\(item.paths.count) path(s) · \(item.options.auditOnly ? "Audit Only" : "Enforcing")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if !item.enabled {
                            Text("Off")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .tag(item.id)
                }
            }

            Divider()

            VStack(spacing: 8) {
                Button("Add AWS Credentials Template") {
                    let template = FileAccessWatchItem(
                        name: "AWSCredentials",
                        paths: [WatchedPath(path: "/Users/*/.aws/*", isPrefix: true)],
                        options: WatchItemOptions(
                            ruleType: .pathsWithAllowedProcesses,
                            auditOnly: true,
                            allowReadAccess: false,
                            blockMessage: "Access to ~/.aws is restricted by policy."
                        ),
                        processes: [WatchedProcess(binaryPath: "/usr/local/bin/aws")]
                    )
                    Task {
                        await state.upsertWatchItem(template)
                        selectedItemID = template.id
                    }
                }
                .frame(maxWidth: .infinity)

                Button("Export FileAccessPolicy.plist…") {
                    state.exportFAAPlistPanel()
                }
                .buttonStyle(.borderedProminent)
                .frame(maxWidth: .infinity)
            }
            .padding(12)
        }
    }

    @ViewBuilder
    private var rightEditor: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                GroupBox("Global FAA Header") {
                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 8) {
                        GridRow {
                            Text("Version").foregroundStyle(.secondary)
                            TextField("v0.1", text: Binding(
                                get: { state.faaPolicy.version },
                                set: { val in
                                    var updated = state.faaPolicy
                                    updated.version = val
                                    Task { await state.saveFAAPolicy(updated) }
                                }
                            ))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 120)
                        }
                        GridRow {
                            Text("EventDetailURL").foregroundStyle(.secondary)
                            TextField("URL template", text: Binding(
                                get: { state.faaPolicy.eventDetailURL },
                                set: { val in
                                    var updated = state.faaPolicy
                                    updated.eventDetailURL = val
                                    Task { await state.saveFAAPolicy(updated) }
                                }
                            ))
                            .textFieldStyle(.roundedBorder)
                        }
                    }
                    .padding(8)
                }

                if let idx = selectedItemIndex {
                    watchItemEditor(item: state.faaPolicy.watchItems[idx])
                }

                GroupBox("Generated FileAccessPolicy.plist Preview") {
                    ScrollView {
                        Text(state.faaPlistXMLPreview())
                            .font(.caption.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                    .frame(height: 220)
                    .padding(6)
                }
            }
            .padding(20)
        }
    }

    @ViewBuilder
    private func watchItemEditor(item: FileAccessWatchItem) -> some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text(item.name)
                        .font(.title3.bold())
                    Spacer()
                    Toggle("Enabled", isOn: binding(for: item, keyPath: \.enabled))
                    Button(role: .destructive) {
                        Task { await state.deleteWatchItem(item) }
                    } label: {
                        Label("Delete", systemImage: "trash")
                    }
                }

                Divider()

                HStack(spacing: 16) {
                    Picker("RuleType", selection: binding(for: item, keyPath: \.options.ruleType)) {
                        ForEach(FAARuleType.allCases) { rt in
                            Text(rt.displayName).tag(rt)
                        }
                    }
                    .frame(width: 300)

                    Toggle("AuditOnly", isOn: binding(for: item, keyPath: \.options.auditOnly))
                    Toggle("AllowReadAccess", isOn: binding(for: item, keyPath: \.options.allowReadAccess))
                }

                TextField("BlockMessage", text: binding(for: item, keyPath: \.options.blockMessage))
                    .textFieldStyle(.roundedBorder)

                Divider()

                HStack {
                    Text("Watched Paths")
                        .font(.headline)
                    Spacer()
                    Button("Add Path") {
                        var copy = item
                        copy.paths.append(WatchedPath(path: "/Users/*/SensitiveFile", isPrefix: false))
                        Task { await state.upsertWatchItem(copy) }
                    }
                }

                ForEach(item.paths) { pathEntry in
                    HStack {
                        TextField("Path glob", text: Binding(
                            get: { pathEntry.path },
                            set: { newValue in
                                var copy = item
                                if let pIdx = copy.paths.firstIndex(where: { $0.id == pathEntry.id }) {
                                    copy.paths[pIdx].path = newValue
                                    Task { await state.upsertWatchItem(copy) }
                                }
                            }
                        ))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))

                        Toggle("IsPrefix", isOn: Binding(
                            get: { pathEntry.isPrefix },
                            set: { newValue in
                                var copy = item
                                if let pIdx = copy.paths.firstIndex(where: { $0.id == pathEntry.id }) {
                                    copy.paths[pIdx].isPrefix = newValue
                                    Task { await state.upsertWatchItem(copy) }
                                }
                            }
                        ))

                        Button(role: .destructive) {
                            var copy = item
                            copy.paths.removeAll { $0.id == pathEntry.id }
                            Task { await state.upsertWatchItem(copy) }
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                    }
                }

                Divider()

                HStack {
                    Text("Process Exceptions / Matchers")
                        .font(.headline)
                    Spacer()
                    Button("Add Process") {
                        var copy = item
                        copy.processes.append(WatchedProcess(signingID: "com.example.tool"))
                        Task { await state.upsertWatchItem(copy) }
                    }
                }

                ForEach(item.processes) { proc in
                    HStack(spacing: 8) {
                        TextField("SigningID", text: processBinding(item: item, proc: proc, keyPath: \.signingID))
                            .textFieldStyle(.roundedBorder)
                        TextField("TeamID", text: processBinding(item: item, proc: proc, keyPath: \.teamID))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 120)
                        TextField("BinaryPath", text: processBinding(item: item, proc: proc, keyPath: \.binaryPath))
                            .textFieldStyle(.roundedBorder)
                        Button(role: .destructive) {
                            var copy = item
                            copy.processes.removeAll { $0.id == proc.id }
                            Task { await state.upsertWatchItem(copy) }
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }
            .padding(8)
        }
    }

    private func binding<T>(for item: FileAccessWatchItem, keyPath: WritableKeyPath<FileAccessWatchItem, T>) -> Binding<T> {
        Binding(
            get: { item[keyPath: keyPath] },
            set: { newValue in
                var copy = item
                copy[keyPath: keyPath] = newValue
                Task { await state.upsertWatchItem(copy) }
            }
        )
    }

    private func processBinding(
        item: FileAccessWatchItem,
        proc: WatchedProcess,
        keyPath: WritableKeyPath<WatchedProcess, String>
    ) -> Binding<String> {
        Binding(
            get: { proc[keyPath: keyPath] },
            set: { newValue in
                var copy = item
                if let idx = copy.processes.firstIndex(where: { $0.id == proc.id }) {
                    copy.processes[idx][keyPath: keyPath] = newValue
                    Task { await state.upsertWatchItem(copy) }
                }
            }
        )
    }
}
