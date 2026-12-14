import Foundation

public struct ProfileExporter: Sendable {
    public init() {}

    public func buildFileAccessPolicyDictionary(from config: FileAccessPolicyConfig) -> [String: Any] {
        var watchItemsDict: [String: Any] = [:]

        for item in config.watchItems where item.enabled {
            let safeName = sanitizeWatchItemName(item.name)
            guard !safeName.isEmpty else { continue }

            let pathsArray: [[String: Any]] = item.paths.compactMap { watched in
                let trimmed = watched.path.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return nil }
                return [
                    "Path": trimmed,
                    "IsPrefix": watched.isPrefix
                ]
            }

            var optionsDict: [String: Any] = [
                "RuleType": item.options.ruleType.rawValue,
                "AuditOnly": item.options.auditOnly,
                "AllowReadAccess": item.options.allowReadAccess,
                "EnableSilentMode": item.options.enableSilentMode,
                "EnableSilentTTYMode": item.options.enableSilentTTYMode
            ]
            if !item.options.blockMessage.isEmpty {
                optionsDict["BlockMessage"] = item.options.blockMessage
            }

            let processesArray: [[String: Any]] = item.processes.compactMap { proc in
                var procDict: [String: Any] = [:]
                if !proc.binaryPath.isEmpty { procDict["BinaryPath"] = proc.binaryPath }
                if !proc.teamID.isEmpty { procDict["TeamID"] = proc.teamID }
                if !proc.signingID.isEmpty { procDict["SigningID"] = proc.signingID }
                if !proc.cdHash.isEmpty { procDict["CDHash"] = proc.cdHash }
                if !proc.certificateSHA256.isEmpty { procDict["CertificateSha256"] = proc.certificateSHA256 }
                return procDict.isEmpty ? nil : procDict
            }

            var itemDict: [String: Any] = [
                "Paths": pathsArray,
                "Options": optionsDict
            ]
            if !processesArray.isEmpty {
                itemDict["Processes"] = processesArray
            }

            watchItemsDict[safeName] = itemDict
        }

        var root: [String: Any] = [
            "Version": config.version.isEmpty ? "v0.1" : config.version,
            "WatchItems": watchItemsDict
        ]
        if !config.eventDetailURL.isEmpty {
            root["EventDetailURL"] = config.eventDetailURL
        }
        return root
    }

    public func exportFileAccessPolicyPlist(from config: FileAccessPolicyConfig) throws -> Data {
        let dict = buildFileAccessPolicyDictionary(from: config)
        return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    public func exportMobileConfig(
        profile: SantaConfigurationProfile,
        faaPolicy: FileAccessPolicyConfig
    ) throws -> Data {
        var santaSettings: [String: Any] = [
            "ClientMode": profile.clientMode.rawValue,
            "EnableBundles": profile.enableBundles,
            "EnableTransitiveRules": profile.enableTransitiveRules,
            "FailClosed": profile.failClosed,
            "RemovableMediaAction": profile.removableMediaAction.rawValue
        ]

        if !profile.syncBaseURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            santaSettings["SyncBaseURL"] = profile.syncBaseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if profile.removableMediaAction == .remount && !profile.removableMediaRemountFlags.isEmpty {
            santaSettings["RemovableMediaRemountFlags"] = profile.removableMediaRemountFlags
        }
        if !profile.eventDetailURL.isEmpty {
            santaSettings["EventDetailURL"] = profile.eventDetailURL
        }
        if !profile.eventDetailText.isEmpty {
            santaSettings["EventDetailText"] = profile.eventDetailText
        }

        if profile.includeInlineFAA {
            santaSettings["FileAccessPolicy"] = buildFileAccessPolicyDictionary(from: faaPolicy)
        } else if !profile.externalFAAPlistPath.isEmpty {
            santaSettings["FileAccessPolicyPlist"] = profile.externalFAAPlistPath
        }

        let managedPrefsPayload: [String: Any] = [
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(profile.profileIdentifier).preferences",
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": "North Pole Security Santa Settings",
            "PayloadContent": [
                "com.northpolesec.santa": [
                    "Forced": [
                        [
                            "mcx_preference_settings": santaSettings
                        ]
                    ]
                ]
            ]
        ]

        let rootProfile: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": profile.profileIdentifier,
            "PayloadUUID": UUID().uuidString,
            "PayloadDisplayName": profile.profileDisplayName,
            "PayloadOrganization": profile.organizationName,
            "PayloadScope": "System",
            "PayloadContent": [managedPrefsPayload]
        ]

        return try PropertyListSerialization.data(fromPropertyList: rootProfile, format: .xml, options: 0)
    }

    public func sanitizeWatchItemName(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".:-_"))
        let filtered = raw.unicodeScalars.filter { allowed.contains($0) }
        return String(String.UnicodeScalarView(filtered).prefix(64))
    }
}
