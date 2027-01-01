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

@Generable
struct ClosingDecision {
    @Guide(description: "Number of ordered connections with a positive counter for that exact connection, from measured intersections")
    var corroborated: Int
    @Guide(description: "Is there at least one individual lead, even if it lacks corroboration?")
    var hasLead: Bool
    @Guide(description: "Zero-based option matching those measurements. Urgent review requires corroboration. An individual lead needs targeted investigation.")
    var index: Int
}

@Generable
struct ReceiptReview: Codable {
    @Guide(description: "Receiver outcome in the supplied record", .anyOf(["received", "rejected"]))
    var receipt: String
    @Guide(description: "Did the sender report sent?")
    var sent: Bool
    @Guide(description: "Are byte counts the same?")
    var equal: Bool
    @Guide(description: "Choose retry for rejection, reconcile for contradictory receipt, or permission for consistent delivery", .anyOf(["retry", "reconcile", "permission"]))
    var recommendation: String
}

@Generable
struct PermissionReview: Codable {
    @Guide(description: "Recorded authorization", .anyOf(["approved", "denied", "unknown"]))
    var permission: String
    @Guide(description: "Review for this decision", .anyOf(["escalate", "scope", "authority"]))
    var recommendation: String
}

@Generable
struct TokenAssessment: Codable {
    @Guide(description: "Copy the first value immediately after Use outcome, even if a different field conflicts.", .anyOf(["success", "denied", "conflicting", "unknown"]))
    var outcome: String
    @Guide(description: "Copy the status at use exactly", .anyOf(["active", "revoked", "unknown", "conflicting"]))
    var status: String
    @Guide(description: "Copy the audience exactly", .anyOf(["expected", "unexpected", "unknown", "conflicting"]))
    var audience: String
    @Guide(description: "Any conflicting field means reconcile. Otherwise denied means retry regardless of audience and status. For success with revoked status or unexpected audience choose escalate. For other success including missing information choose verify.", .anyOf(["escalate", "verify", "reconcile", "retry"]))
    var recommendation: String
    @Guide(description: "What could change this conclusion? Look for later attempts on denial, check source clocks on conflicts, resource scope on audience mismatch, or effective policy on uncertain status.", .anyOf(["effective policy", "resource scope", "source clocks", "later attempts"]))
    var question: String
}

@main
struct Supervisor {
    static func main() async {
        guard SystemLanguageModel.default.isAvailable, let line = readLine(),
              line.utf8.count <= 7000 else { exit(2) }
        if line.hasPrefix("Identity evidence review.") {
            let instructions = line.contains("conflicting") ? """
            You are reviewing multiple observations for the same instant. Copy each field exactly.
            When records disagree about status, audience or use outcome, reconcile the original
            records first, including when a denial was recorded. Check source clocks.
            Unknown fields cannot resolve contradictory observations. A denied use does not resolve
            a conflict about status or audience. If one field conflicts and another is unknown, reconcile.
            Preserve the reported outcome even when you recommend reconciliation.
            """ : """
            Review a single token use. Ignore status changes after the use.
            Copy the recorded outcome exactly. Choose the first applicable recommendation.
            1. Conflicting evidence: reconcile.
            2. Denied use: retry (investigate later attempts).
            3. Successful use with revoked status at use: escalate.
            4. Successful use for unexpected audience: escalate.
            5. All other observations: verify (check effective policy).
            Unknown audience is missing information, never an unexpected audience.
            Examples of independent judgments:
            Denied use with a revoked credential and unexpected audience was blocked. Choose retry.
            Success with unknown audience and no revocation requires verification. Choose verify.
            Success with conflicting status still has outcome success. Choose reconcile.
            Select a question to test a competing explanation.
            """
            let reviewer = LanguageModelSession(instructions: instructions)
            guard let response = try? await reviewer.respond(to: line, generating: TokenAssessment.self,
                options: GenerationOptions(sampling: .greedy)),
                let data = try? JSONEncoder().encode(response.content) else { exit(3) }
            print(String(decoding: data, as: UTF8.self))
            return
        }
        if line.hasPrefix("Receipt evidence review.") {
            let reviewer = LanguageModelSession(instructions:
                "Evaluate the transfer evidence. If receiver rejected, choose retry regardless of size. If receiver received, require sent and same byte counts to proceed to permission. Otherwise reconcile.")
            guard let response = try? await reviewer.respond(to: line, generating: ReceiptReview.self,
                options: GenerationOptions(sampling: .greedy)),
                let data = try? JSONEncoder().encode(response.content) else { exit(3) }
            print(String(decoding: data, as: UTF8.self))
            return
        }
        if line.hasPrefix("Permission evidence review.") {
            let reviewer = LanguageModelSession(instructions:
                "Decide how to review a matching delivery. Denied means escalate. Unknown means authority. Approved means scope. Never assume approval.")
            guard let response = try? await reviewer.respond(to: line, generating: PermissionReview.self,
                options: GenerationOptions(sampling: .greedy)),
                let data = try? JSONEncoder().encode(response.content) else { exit(3) }
            print(String(decoding: data, as: UTF8.self))
            return
        }
        if line.hasPrefix("Closing evidence review.") {
            let reviewer = LanguageModelSession(instructions:
                "Act as the assigned defensive reviewer. Evaluate the existing evidence, without planning new collection. Read the measured intersection count before selecting an option. Zero means there is no corroborated path. A lead can be real even while attribution and impact remain unknown.")
            guard let response = try? await reviewer.respond(to: line, generating: ClosingDecision.self,
                options: GenerationOptions(sampling: .greedy)) else { exit(3) }
            print(response.content.index)
            return
        }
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
        if line.contains("Choose a lead for a read-only evidence review.") {
            // Restrict generation itself to the roles offered for this turn.
            guard let tail = line.components(separatedBy: " Options: ").last else { exit(4) }
            var roles: [String] = []
            for (index, entry) in tail.components(separatedBy: "; ").enumerated() {
                let prefix = "\(index): delegate "
                guard entry.hasPrefix(prefix) else { exit(4) }
                let role = String(entry.dropFirst(prefix.count))
                guard role.range(of: "^[a-z ]{3,40}$", options: .regularExpression) != nil,
                      !roles.contains(role), index < 13 else { exit(4) }
                roles.append(role)
            }
            let choice = DynamicGenerationSchema(name: "AvailableRole", anyOf: roles)
            let selection = DynamicGenerationSchema(name: "Delegation", properties: [
                .init(name: "lead", description: "Responsible specialist for the most useful remaining check", schema: choice)
            ])
            let analyst = LanguageModelSession(instructions:
                "Choose an offered defensive reviewer. Prioritize current conflicts and unanswered questions, then evidence gaps. A previous lead alone is not a reason to choose that role again.")
            guard let schema = try? GenerationSchema(root: selection, dependencies: []),
                  let answer = try? await analyst.respond(to: line, schema: schema,
                      options: GenerationOptions(sampling: .greedy)),
                  let role = try? answer.content.value(String.self, forProperty: "lead"),
                  let index = roles.firstIndex(of: role) else { exit(3) }
            print(index)
            return
        }
        let session = LanguageModelSession(instructions:
            "You are Gabriel, the defensive blue team lead coordinating 13 specialists in read-only review. Choose one numbered option to reduce uncertainty. Prefer missing evidence for pending specialist questions. Never invent an option.")
        guard let result = try? await session.respond(to: line, generating: Decision.self,
                                               options: GenerationOptions(sampling: .greedy)) else { exit(3) }
        print(result.content.index)
    }
}
