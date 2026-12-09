import Darwin
import Foundation
import NetworkExtension
import os

final class TransparentProxyProvider: NETransparentProxyProvider {
    private let logger = Logger(subsystem: CaptureError.errorDomain, category: "provider")

    override func startProxy(
        options: [String: Any]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard preference() != nil else {
            completionHandler(CaptureError.preferences)
            return
        }
        // No macOS build has proved the private ingress owner or original tuple.
        // An enabled OS preference alone must never install traffic rules.
        completionHandler(CaptureError.qualification)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        handle(flow, udpRemote: nil)
    }

    override func handleNewUDPFlow(
        _ flow: NEAppProxyUDPFlow,
        initialRemoteEndpoint remoteEndpoint: NWEndpoint
    ) -> Bool {
        handle(flow, udpRemote: remoteEndpoint)
    }

    private func preference() -> CapturePreference? {
        guard let tunnel = protocolConfiguration as? NETunnelProviderProtocol,
              tunnel.providerBundleIdentifier == CaptureIdentity.extensionID,
              let data = tunnel.providerConfiguration?[CapturePreference.key] as? Data else { return nil }
        return try? CapturePreference.decode(data)
    }

    private func handle(_ flow: NEAppProxyFlow, udpRemote: NWEndpoint?) -> Bool {
        guard let preference = preference() else { return reject(flow, reason: .preferences) }
        let metadata = flow.metaData
        let source = metadata.sourceAppAuditToken.flatMap { token in
            CaptureIdentity.source(
                token: token,
                signingIdentifier: metadata.sourceAppSigningIdentifier,
                codeDirectory: metadata.sourceAppUniqueIdentifier
            )
        }
        switch preference.scope.classify(source) {
        case .system: return false
        case .reject(let reason): return reject(flow, reason: reason)
        case .candidate:
            // TCP lacks an original local endpoint. UDP can have a nil or wildcard
            // binding. Read only the endpoint present before any open or I/O.
            guard let udp = flow as? NEAppProxyUDPFlow,
                  let local = LiteralEndpoint(udp.localEndpoint),
                  let remote = LiteralEndpoint(udpRemote),
                  local.family == remote.family else { return reject(flow, reason: .originalEndpoint) }
            return reject(flow, reason: .privateIngressUnavailable)
        }
    }

    private func reject(_ flow: NEAppProxyFlow, reason: CaptureError) -> Bool {
        logger.error("Captured flow rejected, code \(reason.rawValue, privacy: .public)")
        let error = NSError(domain: NEAppProxyErrorDomain, code: NEAppProxyFlowError.Code.refused.rawValue)
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        return true
    }
}

private struct LiteralEndpoint {
    let family: Int32

    init?(_ endpoint: NWEndpoint?) {
        guard let host = endpoint as? NWHostEndpoint,
              host.port.utf8.allSatisfy({ (48...57).contains($0) }),
              let port = UInt16(host.port), port != 0,
              !host.hostname.utf8.contains(0), !host.hostname.utf8.contains(37) else { return nil }
        var v4 = in_addr()
        if inet_pton(AF_INET, host.hostname, &v4) == 1 {
            let first = withUnsafeBytes(of: &v4) { $0[0] }
            guard v4.s_addr != 0, !(224...239).contains(first) else { return nil }
            family = AF_INET
            return
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, host.hostname, &v6) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        guard bytes.contains(where: { $0 != 0 }),
              !(bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80),
              !(bytes[0] == 0xff),
              !(bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10] == 0xff && bytes[11] == 0xff)
        else { return nil }
        family = AF_INET6
    }
}
