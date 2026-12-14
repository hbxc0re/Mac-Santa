import SantaCore
import SwiftUI

struct RulesManagementView: View {
    @Bindable var state: SantaSuiteState
    @State private var searchText = ""
    @State private var selectedTypeFilter: SantaRuleType?
    @State private var selectedPolicyFilter: SantaRulePolicy?
    @State private var showingEditor = false
    @State private var editingRule: SantaRule?

    private var filteredRules: [SantaRule] {
        state.rules.filter { rule in
            if let typeFilter = selectedTypeFilter, rule.ruleType != typeFilter { return false }
            if let policyFilter = selectedPolicyFilter, rule.policy != policyFilter { return false }
            if searchText.isEmpty { return true }
            let q = searchText.lowercased()
            return rule.identifier.lowercased().contains(q)
                || rule.comment.lowercased().contains(q)
                || rule.customMsg.lowercased().contains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()

            if filteredRules.isEmpty {
                ContentUnavailableView(
                    "No Matching Rules",
                    systemImage: "checklist",
                    description: Text("Add a rule manually, inspect a binary, or import a Santa JSON rule pack.")
                )
            } else {
                List {
                    ForEach(filteredRules) { rule in
                        ruleRow(rule)
                    }
                }
            }
        }
        .navigationTitle("Rules")
        .sheet(isPresented: $showingEditor) {
            RuleEditorSheet(initialRule: editingRule) { saved in
                Task { await state.saveRule(saved) }
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            TextField("Search identifier, comment, or block message…", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 320)

            Picker("Type", selection: $selectedTypeFilter) {
                Text("All Types").tag(SantaRuleType?.none)
                ForEach(SantaRuleType.allCases) { type in
                    Text(type.rawValue).tag(SantaRuleType?.some(type))
                }
            }
            .frame(width: 140)

            Picker("Policy", selection: $selectedPolicyFilter) {
                Text("All Policies").tag(SantaRulePolicy?.none)
                ForEach(SantaRulePolicy.allCases) { policy in
                    Text(policy.displayName).tag(SantaRulePolicy?.some(policy))
                }
            }
            .frame(width: 170)

            Spacer()

            Button("Import JSON…") {
                state.importRulesJSONPanel()
            }
            Button("Export JSON…") {
                state.exportRulesJSONPanel()
            }
            Button {
                editingRule = nil
                showingEditor = true
            } label: {
                Label("Add Rule", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(14)
    }

    private func ruleRow(_ rule: SantaRule) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { enabled in
                    var copy = rule
                    copy.enabled = enabled
                    Task { await state.saveRule(copy) }
                }
            ))
            .labelsHidden()

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(rule.ruleType.rawValue)
                        .font(.caption.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(.secondary.opacity(0.18))
                        .clipShape(RoundedRectangle(cornerRadius: 4))

                    Text(rule.policy.displayName)
                        .font(.caption.bold())
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(policyColor(rule.policy).opacity(0.18))
                        .foregroundStyle(policyColor(rule.policy))
                        .clipShape(RoundedRectangle(cornerRadius: 4))

                    Text(rule.identifier)
                        .font(.system(.callout, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }

                if !rule.comment.isEmpty || !rule.customMsg.isEmpty {
                    Text([rule.comment, rule.customMsg].filter { !$0.isEmpty }.joined(separator: " · "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer()

            Button("Copy santactl") {
                let cmd = state.cliBridge.buildRuleCLICommand(for: rule)
                state.copyToPasteboard(cmd, label: "santactl command")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button("Edit") {
                editingRule = rule
                showingEditor = true
            }
            .controlSize(.small)

            Button(role: .destructive) {
                Task { await state.deleteRule(rule) }
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.borderless)
        }
        .padding(.vertical, 4)
    }

    private func policyColor(_ policy: SantaRulePolicy) -> Color {
        switch policy {
        case .allowlist, .allowlistCompiler: return .green
        case .blocklist, .silentBlocklist: return .red
        case .remove: return .gray
        }
    }
}

private struct RuleEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    let initialRule: SantaRule?
    let onSave: (SantaRule) -> Void

    @State private var ruleType: SantaRuleType = .binary
    @State private var policy: SantaRulePolicy = .allowlist
    @State private var identifier: String = ""
    @State private var customMsg: String = ""
    @State private var customURL: String = ""
    @State private var comment: String = ""
    @State private var enabled: Bool = true

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(initialRule == nil ? "New Santa Rule" : "Edit Santa Rule")
                .font(.title2.bold())

            Form {
                Picker("Rule Type", selection: $ruleType) {
                    ForEach(SantaRuleType.allCases) { type in
                        Text(type.displayName).tag(type)
                    }
                }
                Picker("Policy", selection: $policy) {
                    ForEach(SantaRulePolicy.allCases) { p in
                        Text(p.displayName).tag(p)
                    }
                }
                TextField("Identifier", text: $identifier, prompt: Text(ruleType.identifierPlaceholder))
                    .font(.system(.body, design: .monospaced))
                TextField("Custom Block Message (optional)", text: $customMsg)
                TextField("Custom Info URL (optional)", text: $customURL)
                TextField("Admin Comment", text: $comment)
                Toggle("Rule Enabled in Sync Feed", isOn: $enabled)
            }
            .formStyle(.grouped)

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Save Rule") {
                    let rule = SantaRule(
                        id: initialRule?.id ?? UUID(),
                        ruleType: ruleType,
                        policy: policy,
                        identifier: identifier,
                        customMsg: customMsg,
                        customURL: customURL,
                        comment: comment,
                        creationDate: initialRule?.creationDate ?? Date(),
                        enabled: enabled
                    )
                    onSave(rule)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(identifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 520, height: 420)
        .onAppear {
            if let initialRule {
                ruleType = initialRule.ruleType
                policy = initialRule.policy
                identifier = initialRule.identifier
                customMsg = initialRule.customMsg
                customURL = initialRule.customURL
                comment = initialRule.comment
                enabled = initialRule.enabled
            }
        }
    }
}
