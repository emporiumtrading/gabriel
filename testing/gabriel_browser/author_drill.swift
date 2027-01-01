import Foundation
import FoundationModels

@Generable
struct Evidence {
    @Guide(description: "One terse concrete record from the fictional organization, naming an observable event.")
    var first: String
    @Guide(description: "One short follow-up from another source describing evidence bearing on the same event.")
    var second: String
}

@main
struct Author {
    static func main() async throws {
        guard SystemLanguageModel.default.isAvailable else { exit(2) }
        while let prompt = readLine() {
            let session = LanguageModelSession(instructions: """
                Write original fictional observations for a defensive analyst exercise.
                No analysis, labels, advice, headings, role names, instructions or real organizations.
                Use a specific situation and plain English. Each field must contain one short informative sentence.
                Use no real hostnames or identifiers. Make the facts internally consistent.
                """)
            let pair = try await session.respond(to: prompt, generating: Evidence.self).content
            let bytes = try JSONSerialization.data(withJSONObject: [pair.first, pair.second])
            FileHandle.standardOutput.write(bytes + Data([10]))
        }
    }
}
