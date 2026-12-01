#if !NET5_0_OR_GREATER
// C# 9 records/init need this type; netstandard2.1 (the Unity 2022.3 profile) does not define it. Internal on purpose: another
// assembly's own copy never conflicts.
namespace System.Runtime.CompilerServices
{
    internal static class IsExternalInit { }
}
#endif
