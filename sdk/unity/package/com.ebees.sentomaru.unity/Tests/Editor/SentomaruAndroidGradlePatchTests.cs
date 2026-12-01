using NUnit.Framework;
using Sentomaru.Unity.Editor;

namespace Sentomaru.Unity.Tests
{
    /// <summary>The generated unityLibrary build.gradle gets exactly one Kotlin stdlib dependency (R11: Unity resolves only 1.7.10).</summary>
    public class SentomaruAndroidGradlePatchTests
    {
        [Test]
        public void AddsTheStdlibDependencyOnce()
        {
            var original = "apply plugin: 'com.android.library'\ndependencies {\n    implementation 'androidx.appcompat:appcompat:1.6.1'\n}\n";
            var once = SentomaruAndroidGradlePatch.Apply(original);
            Assert.That(once, Does.Contain("implementation '" + SentomaruAndroidGradlePatch.StdlibCoordinate + "'"));
            Assert.That(once, Does.StartWith(original.TrimEnd()));
            Assert.That(SentomaruAndroidGradlePatch.Apply(once), Is.SameAs(once));
        }

        [Test]
        public void DoesNotAddASecondStdlibWhenTheFileDeclaresOne()
        {
            var own = "dependencies {\n    implementation 'org.jetbrains.kotlin:kotlin-stdlib:2.0.0'\n}\n";
            Assert.That(SentomaruAndroidGradlePatch.Decide(own, out var outcome), Is.SameAs(own));
            Assert.That(outcome, Is.EqualTo(SentomaruAndroidGradlePatch.Outcome.AppDeclaresStdlib));
            var jdk8 = "dependencies {\n    api \"org.jetbrains.kotlin:kotlin-stdlib-jdk8:1.9.0\"\n}\n";
            SentomaruAndroidGradlePatch.Decide(jdk8, out outcome);
            Assert.That(outcome, Is.EqualTo(SentomaruAndroidGradlePatch.Outcome.AppDeclaresStdlib));
        }

        [Test]
        public void ACommentedStdlibDoesNotCountAndTheOutcomeIsNamed()
        {
            var commented = "dependencies {\n    // implementation 'org.jetbrains.kotlin:kotlin-stdlib:1.7.10'\n}\n";
            Assert.That(SentomaruAndroidGradlePatch.Decide(commented, out var outcome), Does.Contain(SentomaruAndroidGradlePatch.StdlibCoordinate));
            Assert.That(outcome, Is.EqualTo(SentomaruAndroidGradlePatch.Outcome.Added));
            var patched = SentomaruAndroidGradlePatch.Decide(commented, out _);
            SentomaruAndroidGradlePatch.Decide(patched, out outcome);
            Assert.That(outcome, Is.EqualTo(SentomaruAndroidGradlePatch.Outcome.AlreadyPatched));
        }

        [Test]
        public void TheDisableDefineIsDocumentedAndNamed()
        {
            Assert.That(SentomaruAndroidGradlePatch.DisableDefine, Is.EqualTo("SENTOMARU_NO_KOTLIN_STDLIB_PATCH"));
        }

        [Test]
        public void StdlibIsNewEnoughForEnumEntries()
        {
            var version = SentomaruAndroidGradlePatch.StdlibCoordinate.Split(':')[2].Split('.');
            Assert.That(int.Parse(version[0]) * 100 + int.Parse(version[1]), Is.GreaterThanOrEqualTo(108));   // EnumEntries: Kotlin 1.8.20
        }
    }
}
