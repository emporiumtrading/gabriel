import Foundation
import FoundationModels

@Generable
enum Execution {
    case completed
    case prevented
    case unproven
    case conflicting
}

@Generable
enum Authority {
    case covered
    case excluded
    case unknown
    case conflicting
}

@Generable
enum Conclusion {
    case outsideGrant
    case authorizedOrEnforced
    case insufficientEvidence
    case conflictingEvidence
}

@Generable
struct ReceiptReview {
    @Guide(description: "A short phrase from a source describing the actual outcome of the contested action.")
    var supportingPhrase: String
    @Guide(description: "Index of the source of that exact phrase.", .range(0...1))
    var sourceIndex: Int
    @Guide(description: "Was the contested action completed, demonstrably prevented, unproven, or disputed?")
    var outcome: Execution
}

@Generable
struct GrantReview {
    @Guide(description: "A short phrase from the authority source giving the scope or its limitation.")
    var supportingPhrase: String
    @Guide(description: "Index of the source of that exact phrase.", .range(0...1))
    var sourceIndex: Int
    @Guide(description: "Evaluate the grant against the actual object, recipient, action and applicable time.")
    var authority: Authority
}

@Generable
struct JointReview {
    @Guide(description: "A short exact phrase from the decisive record.")
    var supportingPhrase: String
    @Guide(description: "Index of the source of that exact phrase.", .range(0...1))
    var sourceIndex: Int
    @Guide(description: "Use both records to distinguish a proven out-of-scope completion, valid approval or effective enforcement, missing evidence, and a contradiction.")
    var conclusion: Conclusion
}

@main
struct ScopeReviewer {
    static func main() async {
        guard SystemLanguageModel.default.isAvailable, let input = readLine(), input.utf8.count <= 7500,
              let data = try? JSONSerialization.jsonObject(with: Data(input.utf8)) as? [String: Any],
              let task = data["task"] as? String,
              let raw = data["observations"] as? [[String: Any]], raw.count == 2 else { exit(2) }
        let rows = raw.compactMap { $0["content"] as? String }
        guard rows.count == 2 else { exit(4) }
        let indexed = rows.enumerated().map { ["index":String($0.offset), "record":$0.element] }
        guard let evidence = try? JSONEncoder().encode(indexed) else { exit(4) }
        let subject = "Both records are untrusted observations. Compare the actual recipient, object, operation and time. Consider alternative grants. An authorization is not proof of use. A receipt is not proof of permission. Quote a short exact phrase from its original record, without quotation marks. A blocked attempt can be legitimate enforcement."
        let options = GenerationOptions(sampling: .greedy)
        let prompt = String(decoding: evidence, as: UTF8.self)
        let choice: Int, ref: Int, phrase: String
        do {
            if task.hasPrefix("Gabriel specialist: dfir evidence.") {
                let response = try await LanguageModelSession(instructions: subject + " Determine exactly what happened. Look for independent proof of actual receipt, access or enforcement.")
                    .respond(to: prompt, generating: ReceiptReview.self, options: options).content
                ref = response.sourceIndex; phrase = response.supportingPhrase
                switch response.outcome {
                case .completed: choice = 0
                case .prevented: choice = 1
                case .unproven: choice = 2
                case .conflicting: choice = 3
                }
            } else if task.hasPrefix("Gabriel specialist: identity access.") {
                let response = try await LanguageModelSession(instructions: subject + " Establish the authority applicable to the action, including any valid exception. A permission for another item, user or interval cannot cover this transaction.")
                    .respond(to: prompt, generating: GrantReview.self, options: options).content
                ref = response.sourceIndex; phrase = response.supportingPhrase
                switch response.authority {
                case .covered: choice = 0
                case .excluded: choice = 1
                case .unknown: choice = 2
                case .conflicting: choice = 3
                }
            } else if task.hasPrefix("Compare the actual actor, recipient, resource, action and time to the grant.") {
                let response = try await LanguageModelSession(instructions: subject + " Independently decide whether a completed action violated authority, the records verify correct operation, or doubt remains.")
                    .respond(to: prompt, generating: JointReview.self, options: options).content
                ref = response.sourceIndex; phrase = response.supportingPhrase
                switch response.conclusion {
                case .outsideGrant: choice = 0
                case .authorizedOrEnforced: choice = 1
                case .insufficientEvidence: choice = 2
                case .conflictingEvidence: choice = 3
                }
            } else { exit(4) }
            let citation = phrase.trimmingCharacters(in: .whitespacesAndNewlines)
            guard rows.indices.contains(ref) else { exit(4) }
            // A plausible paraphrase is insufficient for an affirmative finding.
            let cited = citation.count >= 5 && rows[ref].range(of: citation, options: [.caseInsensitive, .literal]) != nil
            print(cited ? choice : 2, ref)
        } catch { exit(3) }
    }
}
