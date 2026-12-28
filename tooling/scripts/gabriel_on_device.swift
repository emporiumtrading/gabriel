import Foundation
import FoundationModels

@Generable
struct Decision {
    @Guide(description: "Zero-based index of the most useful offered option")
    var index: Int
}

@main
struct Supervisor {
    static func main() async {
        guard SystemLanguageModel.default.isAvailable, let line = readLine(),
              line.utf8.count <= 7000 else { exit(2) }
        let session = LanguageModelSession(instructions:
            "You are Gabriel, the defensive blue team lead coordinating 13 specialists in read-only review. Choose one numbered option to reduce uncertainty. Prefer missing evidence for pending specialist questions. Never invent an option.")
        guard let result = try? await session.respond(to: line, generating: Decision.self,
                                               options: GenerationOptions(sampling: .greedy)) else { exit(3) }
        print(result.content.index)
    }
}
