import Foundation

@main
enum CapturePolicyTests {
    static func main() throws {
        let chosen = ApplicationIdentity(
            team: "ABCDE12345", identifier: "org.example.viewer", codeDirectory: Data(repeating: 1, count: 20)
        )
        let sameName = ApplicationIdentity(
            team: "ABCDE12345", identifier: "org.example.other", codeDirectory: chosen.codeDirectory
        )
        let otherSigner = ApplicationIdentity(
            team: "FGHIJ67890", identifier: chosen.identifier, codeDirectory: chosen.codeDirectory
        )
        let newBinary = ApplicationIdentity(
            team: chosen.team, identifier: chosen.identifier, codeDirectory: Data(repeating: 2, count: 20)
        )
        let only = ApplicationScope(mode: .only, applications: [chosen])
        precondition(only.classify(chosen) == .candidate)
        precondition(only.classify(sameName) == .system)
        precondition(only.classify(otherSigner) == .system)
        precondition(only.classify(newBinary) == .reject(.sourceIdentity))
        precondition(only.classify(nil) == .reject(.sourceIdentity))
        let exclude = ApplicationScope(mode: .exclude, applications: [chosen])
        precondition(exclude.classify(chosen) == .system)
        precondition(exclude.classify(sameName) == .candidate)
        precondition(exclude.classify(newBinary) == .reject(.sourceIdentity))
        precondition(exclude.classify(nil) == .reject(.sourceIdentity))

        let owner = UUID()
        let generation = UUID()
        let preference = try CapturePreference(owner: owner, generation: generation, scope: only)
        let encoded = try preference.encode()
        let saved = try CapturePreference.decode(encoded)
        precondition(saved == preference)
        precondition(saved.belongs(to: owner, generation: generation))
        precondition(!saved.belongs(to: UUID(), generation: generation))
        precondition(!saved.belongs(to: owner, generation: UUID()))

        let challenge = Data(repeating: 9, count: 32)
        let hello = try CaptureHello(owner: owner, generation: generation, nonce: challenge)
        let now = ContinuousClock().now
        let lease = CaptureLease(hello: hello, expires: now.advanced(by: .seconds(1)))
        precondition(lease.accepts(hello.wire, at: now))
        precondition(!lease.accepts(hello.wire + Data([0]), at: now))
        precondition(!lease.accepts(hello.wire, at: now.advanced(by: .seconds(1))))
        let stale = try CaptureHello(owner: owner, generation: UUID(), nonce: challenge)
        precondition(!lease.accepts(stale.wire, at: now))
        let foreign = try CaptureHello(owner: UUID(), generation: generation, nonce: challenge)
        precondition(!lease.accepts(foreign.wire, at: now))
    }
}
