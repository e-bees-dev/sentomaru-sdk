#nullable enable
using System;
using System.IO;
using UnityEditor.Android;
using UnityEngine;

namespace Sentomaru.Unity.Editor
{
    /// <summary>
    /// The Sentomaru Android libraries are compiled with Kotlin 2.2 and need <c>kotlin.enums.EnumEntriesKt</c> (Kotlin 1.8.20 or newer).
    /// Unity's generated Gradle project resolves only kotlin-stdlib 1.7.10 (through appcompat), and the package cannot ship a stdlib jar
    /// next to it ("Duplicate class kotlin.*"), so the SDK crashed in <c>initialize</c> on a device (28/11/2026). This adds a Maven
    /// dependency on the stdlib to the generated unityLibrary module: Gradle then resolves ONE, newer stdlib. Needs Maven Central, which
    /// Unity's generated project already declares.
    /// Idempotent (a marker) and it does not add a second one when the generated file already declares a <c>kotlin-stdlib</c>. The build
    /// log says what it did. To turn it off (the app already provides a stdlib 1.8.20 or newer) add the scripting define
    /// <see cref="DisableDefine"/> in Player Settings; it stays ON by default because the SDK needs it.
    /// </summary>
    public sealed class SentomaruAndroidGradlePatch : IPostGenerateGradleAndroidProject
    {
        public const string Marker = "// sentomaru: kotlin-stdlib";
        public const string StdlibCoordinate = "org.jetbrains.kotlin:kotlin-stdlib:2.2.20";

        public const string DisableDefine = "SENTOMARU_NO_KOTLIN_STDLIB_PATCH";

        public enum Outcome { Added, AlreadyPatched, AppDeclaresStdlib }

        public int callbackOrder => 100;

        public void OnPostGenerateGradleAndroidProject(string path)
        {
#if SENTOMARU_NO_KOTLIN_STDLIB_PATCH
            Debug.Log("[Sentomaru] kotlin-stdlib patch OFF (" + DisableDefine + "): the generated Gradle project is untouched. The app must provide kotlin-stdlib 1.8.20 or newer, or the SDK crashes in initialize (kotlin.enums.EnumEntriesKt).");
            return;
#else
            var file = Path.Combine(path, "build.gradle");
            if (!File.Exists(file)) throw new UnityEditor.Build.BuildFailedException("Sentomaru: " + file + " not found; cannot add the Kotlin stdlib dependency.");
            var text = File.ReadAllText(file);
            var patched = Decide(text, out var outcome);
            if (outcome == Outcome.Added)
            {
                File.WriteAllText(file, patched);
                Debug.Log("[Sentomaru] added implementation '" + StdlibCoordinate + "' to " + file + " (Unity resolves only kotlin-stdlib 1.7.10; the SDK needs 1.8.20 or newer). To turn this off, add the scripting define " + DisableDefine + " and provide the stdlib yourself.");
            }
            else if (outcome == Outcome.AlreadyPatched) Debug.Log("[Sentomaru] " + file + " already has the kotlin-stdlib dependency (marker found); nothing changed.");
            else Debug.LogWarning("[Sentomaru] " + file + " already declares a kotlin-stdlib dependency; nothing added. It must resolve to 1.8.20 or newer, or the SDK crashes in initialize (kotlin.enums.EnumEntriesKt).");
#endif
        }

        /// <summary>The decision: already patched (marker), the file already declares a <c>org.jetbrains.kotlin:kotlin-stdlib*</c> dependency (a non-comment line), or add the block.</summary>
        public static string Decide(string gradle, out Outcome outcome)
        {
            if (gradle.Contains(Marker)) { outcome = Outcome.AlreadyPatched; return gradle; }
            foreach (var line in gradle.Split('\n'))
            {
                var t = line.TrimStart();
                if (!t.StartsWith("//", StringComparison.Ordinal) && t.Contains("org.jetbrains.kotlin:kotlin-stdlib")) { outcome = Outcome.AppDeclaresStdlib; return gradle; }
            }
            outcome = Outcome.Added;
            return gradle.TrimEnd() + "\n\n" + Marker + " (needed for kotlin.enums.EnumEntriesKt)\ndependencies {\n    implementation '" + StdlibCoordinate + "'\n}\n";
        }

        /// <summary>Returns <paramref name="gradle"/> itself when nothing is to be added (see <see cref="Decide"/>), else the text with the dependency block appended.</summary>
        public static string Apply(string gradle)
        {
            return Decide(gradle, out _);
        }
    }
}
