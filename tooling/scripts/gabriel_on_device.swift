import Foundation
import FoundationModels

@Generable
struct Decision {
    @Guide(description: "Zero-based index of the most useful offered option")
    var index: Int
}

@Generable
struct InvestigationBrief: Codable {
    @Guide(description: "One short tentative defensive hypothesis grounded in the supplied observations")
    var hypothesis: String
    @Guide(description: "One short plausible benign explanation that could produce the same observations")
    var alternative: String
    @Guide(description: "A concise question that distinguishes those explanations using an offered comparison")
    var test: String
    @Guide(description: "Zero-based index of the offered option that best tests that question")
    var index: Int
}

@Generable
struct TemporalComparison: Codable {
    @Guide(description: "Zero-based index of the earlier activity category")
    var earlier: Int
    @Guide(description: "Different zero-based index for a later activity category")
    var later: Int
    @Guide(description: "Shared label on the same device, 0 for program or 1 for account", .range(0...1))
    var binding: Int
    @Guide(description: "Maximum separation in seconds", .range(1...900))
    var seconds: Int
}

@main
struct Supervisor {
    static func main() async {
        guard SystemLanguageModel.default.isAvailable, let line = readLine(),
              line.utf8.count <= 7000 else { exit(2) }
        if line.hasPrefix("Design local comparison.") {
            let analyst = LanguageModelSession(instructions:
                "You are a defensive analyst. Compose a temporal test from the supplied categories. Use only available indexes and a common binding listed for both categories. Seek new evidence. No commands.")
            guard let response = try? await analyst.respond(to: line, generating: TemporalComparison.self,
                options: GenerationOptions(sampling: .greedy)),
                let data = try? JSONEncoder().encode(response.content) else { exit(3) }
            print(String(decoding: data, as: UTF8.self))
            return
        }
        if line.contains("Investigation brief.") {
            let investigator = LanguageModelSession(instructions:
                "You are Gabriel, a defensive incident lead. Form competing hypotheses, then choose a numbered comparison to distinguish them. Use plain English, a single short sentence per field. Do not give commands or assert compromise. No invented identifiers.")
            guard let response = try? await investigator.respond(to: line, generating: InvestigationBrief.self,
                options: GenerationOptions(sampling: .greedy)),
                let data = try? JSONEncoder().encode(response.content) else { exit(3) }
            print(String(decoding: data, as: UTF8.self))
            return
        }
        let session = LanguageModelSession(instructions:
            "You are Gabriel, the defensive blue team lead coordinating 13 specialists in read-only review. Choose one numbered option to reduce uncertainty. Prefer missing evidence for pending specialist questions. Never invent an option.")
        guard let result = try? await session.respond(to: line, generating: Decision.self,
                                               options: GenerationOptions(sampling: .greedy)) else { exit(3) }
        print(result.content.index)
    }
}
