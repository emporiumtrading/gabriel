typealias G = LanguageModelSession.GenerationError
let c = G.Context(debugDescription: "")
let r = G.Refusal(transcriptEntries: [])
let cases: [(G, Int32)] = [(.refusal(r,c),5),(.guardrailViolation(c),5),(.exceededContextWindowSize(c),6),
    (.rateLimited(c),7),(.concurrentRequests(c),8),(.decodingFailure(c),9),
    (.assetsUnavailable(c),10),(.unsupportedGuide(c),11),(.unsupportedLanguageOrLocale(c),11)]
for (e,n) in cases { precondition(reviewerFailure(e) == n) }
let outage=NSError(domain:"com.apple.SensitiveContentAnalysisML",code:15)
precondition(reviewerFailure(outage)==12)
precondition(reviewerFailure(NSError(domain:"other",code:15))==3)
precondition(reviewerFailure(NSError(domain:"outer",code:-1,userInfo:[NSUnderlyingErrorKey:outage]))==12)
precondition(reviewerFailure(NSError(domain:"outer",code:-1,userInfo:["NSMultipleUnderlyingErrorsKey":[outage]]))==12)
print("13 failure classification checks passed")
