package probe

/** K1 probe: the smallest common API that crosses both native SDKs. `state()` returns the SDK's stable state name. */
interface ProbeClient {
    suspend fun state(): String
}

/** Android: the application Context. iOS: an empty object. */
expect class PlatformContext

expect fun createProbeClient(context: PlatformContext): ProbeClient

/** Same stable code the native SDK uses; never a server body or a request value. */
class ProbeException(val code: String) : RuntimeException(code)
