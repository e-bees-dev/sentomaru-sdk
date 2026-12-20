#nullable enable
using System;
using Sentomaru.Hybrid;
using UnityEngine.Networking;

namespace Sentomaru.Unity
{
    /// <summary>
    /// G14 (#754, Unity): the <c>network-pinning</c> section (<see cref="SentomaruPins"/>) on a <see cref="UnityWebRequest"/>. Call
    /// <see cref="Apply"/> on each request before <c>SendWebRequest</c>:
    /// <list type="bullet">
    /// <item>to a pinned host, <c>http</c> or a trailing dot throws <see cref="SentomaruPinningRefusedException"/> (also after the
    /// expiration), and nothing is sent;</item>
    /// <item>while the pin-set is active, a pinned request gets a <see cref="SentomaruPinnedCertificateHandler"/> for its host and
    /// <c>redirectLimit = 0</c> (a redirect would reach another URL with a handler built for this one, and an <c>http</c> hop would
    /// skip the refusal above: the app follows redirects itself, calling <see cref="Apply"/> again);</item>
    /// <item>any other request is left untouched (the platform's own validation).</item>
    /// </list>
    /// No host test: this file needs UnityEngine. The logic it calls (<see cref="SentomaruPins"/>) is tested on .NET.
    /// </summary>
    public static class SentomaruUnityPinning
    {
        public static void Apply(UnityWebRequest request, SentomaruPins pins)
        {
            if (request is null) throw new ArgumentNullException(nameof(request));
            if (pins is null) throw new ArgumentNullException(nameof(pins));
            var url = new Uri(request.url);
            var refused = pins.Refusal(url);
            if (refused != null) throw refused;
            if (pins.DomainFor(url.Host) == null || !pins.IsActive()) return;
            request.certificateHandler = new SentomaruPinnedCertificateHandler(pins, url.Host);
            request.disposeCertificateHandlerOnDispose = true;
            request.redirectLimit = 0;
        }
    }

    /// <summary>
    /// G14 (#754, Unity): accepts the server only when the leaf certificate Unity hands over carries a key in <c>pins</c> or
    /// <c>backupPins</c> of the request's host. Unity calls <see cref="ValidateCertificate"/> with the leaf only, so the pin is the
    /// whole decision this handler makes; whether a platform still checks the chain and the name after a <c>true</c> answer is not
    /// measured (no editor, player or device run).
    /// </summary>
    public sealed class SentomaruPinnedCertificateHandler : CertificateHandler
    {
        private readonly SentomaruPins _pins;
        private readonly string _host;

        public SentomaruPinnedCertificateHandler(SentomaruPins pins, string host)
        {
            _pins = pins ?? throw new ArgumentNullException(nameof(pins));
            _host = host ?? throw new ArgumentNullException(nameof(host));
        }

        protected override bool ValidateCertificate(byte[] certificateData) => _pins.AcceptsLeaf(_host, certificateData);
    }
}
