import Foundation
import Sentomaru

/// G14 (#754): the `URLProtocol` that ``SentomaruHybridPinning/sessionConfiguration()`` puts first in a `URLSession`
/// configuration (React Native's, the app's own) and ``SentomaruHybridPinning/registerForSharedSession()`` registers for
/// `URLSession.shared`. It takes only requests to a host the installed section names, refuses `http` and a
/// trailing dot before connecting, and runs the rest on an inner `URLSession` whose TLS server-trust challenge goes to
/// the iOS SDK's `PinnedSessionDelegate`. Responses, data, redirects and errors are passed back to the calling
/// session unchanged; nothing is cached by this protocol.
public final class SentomaruPinnedURLProtocol: URLProtocol, @unchecked Sendable {
    /// The installed pins and the inner session (one per install), behind a lock.
    final class State: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var pins: SentomaruPins?
        private var session: URLSession?
        private var trust: PinnedSessionDelegate?
        private var running: [Int: SentomaruPinnedURLProtocol] = [:]
        /// The inner session's configuration: `.ephemeral` (no shared cookie, cache or credential store is touched by
        /// this protocol; the calling session keeps its own). Tests replace it with a stubbed one.
        var innerConfiguration: () -> URLSessionConfiguration = { URLSessionConfiguration.ephemeral }

        func install(_ pins: SentomaruPins) {
            lock.withLock {
                session?.invalidateAndCancel()
                self.pins = pins
                trust = PinnedSessionDelegate(pins: pins)
                let queue = OperationQueue()
                queue.maxConcurrentOperationCount = 1
                session = URLSession(configuration: innerConfiguration(), delegate: self, delegateQueue: queue)
            }
        }

        func uninstall() {
            lock.withLock {
                session?.invalidateAndCancel()
                (pins, trust, session, running) = (nil, nil, nil, [:])
            }
        }

        var currentPins: SentomaruPins? { lock.withLock { pins } }

        func start(_ request: URLRequest, for owner: SentomaruPinnedURLProtocol) -> URLSessionDataTask? {
            lock.withLock {
                guard let session else { return nil }
                let marked = (request as NSURLRequest).mutableCopy() as! NSMutableURLRequest
                URLProtocol.setProperty(true, forKey: SentomaruPinnedURLProtocol.innerKey, in: marked)
                let task = session.dataTask(with: marked as URLRequest)
                running[task.taskIdentifier] = owner
                return task
            }
        }

        private func owner(_ task: URLSessionTask) -> SentomaruPinnedURLProtocol? { lock.withLock { running[task.taskIdentifier] } }
        private func finish(_ task: URLSessionTask) -> SentomaruPinnedURLProtocol? {
            lock.withLock { running.removeValue(forKey: task.taskIdentifier) }
        }

        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            guard let trust = lock.withLock({ self.trust }) else { return completionHandler(.cancelAuthenticationChallenge, nil) }
            trust.urlSession(session, didReceive: challenge, completionHandler: completionHandler)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            guard let owner = finish(task) else { return completionHandler(nil) }
            completionHandler(nil)
            task.cancel()
            if let pins = currentPins, let refused = SentomaruHybridPinning.refusal(for: request.url, pins: pins) {
                // A redirect hop to `http` or to a trailing dot on a pinned host: refused before it is connected.
                owner.client?.urlProtocol(owner, didFailWithError: refused)
                return
            }
            // The calling session re-issues the hop itself (through this protocol again when its host is pinned).
            owner.client?.urlProtocol(owner, wasRedirectedTo: request, redirectResponse: response)
            owner.client?.urlProtocol(owner, didFailWithError: NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError))
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            if let owner = owner(dataTask) { owner.client?.urlProtocol(owner, didReceive: response, cacheStoragePolicy: .notAllowed) }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            if let owner = owner(dataTask) { owner.client?.urlProtocol(owner, didLoad: data) }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            guard let owner = finish(task) else { return }
            if let error { owner.client?.urlProtocol(owner, didFailWithError: error) } else { owner.client?.urlProtocolDidFinishLoading(owner) }
        }
    }

    static let state = State()
    /// Marks the inner request, so this protocol never takes its own request again (when it is also registered globally).
    static let innerKey = "br.com.ebees.sentomaru.hybrid.pinned-inner"
    private var innerTask: URLSessionDataTask?

    static func install(_ pins: SentomaruPins) { state.install(pins) }

    override public class func canInit(with request: URLRequest) -> Bool {
        if URLProtocol.property(forKey: innerKey, in: request) != nil { return false }
        guard let url = request.url, let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = url.host, let pins = state.currentPins else { return false }
        return pins.domainFor(host) != nil
    }

    override public class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override public func startLoading() {
        guard let pins = Self.state.currentPins else {
            return client?.urlProtocol(self, didFailWithError: URLError(.cancelled)) ?? ()
        }
        if let refused = SentomaruHybridPinning.refusal(for: request.url, pins: pins) {
            return client?.urlProtocol(self, didFailWithError: refused) ?? ()
        }
        guard let task = Self.state.start(request, for: self) else {
            return client?.urlProtocol(self, didFailWithError: URLError(.cancelled)) ?? ()
        }
        innerTask = task
        task.resume()
    }

    override public func stopLoading() {
        innerTask?.cancel()
    }
}
