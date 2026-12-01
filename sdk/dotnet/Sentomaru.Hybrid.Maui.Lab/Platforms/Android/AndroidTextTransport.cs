using Java.Lang;
using Java.Lang.Reflect;

namespace Sentomaru.Hybrid.Maui.Lab.Platforms.Android;

/// <summary>
/// Transporte de <c>AndroidNativeSentomaru</c>: <c>SentomaruTextBridge.call(method, argsJson, timeoutMs)</c> (sdk/hybrid-core, dentro do
/// AAR do sdk/unity/android) por reflexao Java, sem biblioteca de binding. Bloqueia; o adaptador ja o roda em thread de pool (a chamada
/// no thread principal e recusada pelo proprio Kotlin). Nao provado em aparelho.
/// </summary>
internal sealed class AndroidTextTransport
{
    private const string BridgeClass = "br.com.ebees.sentomaru.hybrid.SentomaruTextBridge";
    private readonly Java.Lang.Object _bridge;
    private readonly Method _call;

    public AndroidTextTransport()
    {
        var cls = Class.ForName(BridgeClass) ?? throw new IllegalStateException("SentomaruTextBridge ausente: o AAR nao entrou no app");
        var ctor = cls.GetConstructor(Class.FromType(typeof(global::Android.Content.Context)))
            ?? throw new IllegalStateException("construtor SentomaruTextBridge(Context) ausente");
        _bridge = (Java.Lang.Object)ctor.NewInstance(global::Android.App.Application.Context)!;
        _call = cls.GetMethod("call", Class.FromType(typeof(Java.Lang.String)), Class.FromType(typeof(Java.Lang.String)), Java.Lang.Long.Type!)
            ?? throw new IllegalStateException("metodo call(String, String, long) ausente");
    }

    public string Call(string method, string argsJson, long timeoutMs)
    {
        try
        {
            var reply = _call.Invoke(_bridge, new Java.Lang.String(method), new Java.Lang.String(argsJson), Java.Lang.Long.ValueOf(timeoutMs));
            return reply?.ToString() ?? "{\"code\":\"ChannelError\",\"message\":\"empty native reply\"}";
        }
        catch (InvocationTargetException)
        {
            return "{\"code\":\"ChannelError\",\"message\":\"native call failed\"}";
        }
    }
}
