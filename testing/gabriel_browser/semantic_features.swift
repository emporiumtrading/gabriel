// English sentence vectors from the installed Mac language resources only.
import Foundation
import NaturalLanguage

guard let embedding = NLEmbedding.sentenceEmbedding(for: .english) else { exit(2) }
while let line = readLine() {
    guard let sentences = try? JSONDecoder().decode([String].self, from: Data(line.utf8)) else { exit(3) }
    let vectors = sentences.compactMap { embedding.vector(for: $0) }
    guard vectors.count == sentences.count else { exit(4) }
    print(String(decoding: try JSONEncoder().encode(vectors), as: UTF8.self))
}
