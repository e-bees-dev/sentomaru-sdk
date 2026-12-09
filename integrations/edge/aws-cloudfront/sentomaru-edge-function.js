// Plano 46 / W-B14 (#609): AWS CloudFront Function connector for Sentomaru Shield Web.
// Strips any client-spoofed X-Sentomaru-Edge-* header (only those: the SDK's other X-Sentomaru-* headers pass untouched) and propagates
// edge metadata to the origin.
// A CloudFront Function holds no secret: put the shared secret in the ORIGIN custom header X-Sentomaru-Edge-Auth
// (CloudFront origin settings). CloudFront adds it to the origin request after this function ran and overwrites a
// viewer header of the same name, and this function already removed every client-sent X-Sentomaru-Edge-* header.

function handler(event) {
  var request = event.request;
  var headers = request.headers || {};

  // Strip client-spoofed edge headers before forwarding to origin.
  var keys = Object.keys(headers);
  for (var i = 0; i < keys.length; i++) {
    var k = keys[i].toLowerCase();
    if (k.indexOf('x-sentomaru-edge-') === 0) {
      delete headers[keys[i]];
    }
  }

  headers['x-sentomaru-edge-provider'] = { value: 'aws-cloudfront' };
  if (event.viewer && event.viewer.ip) {
    headers['x-sentomaru-edge-client-ip'] = { value: event.viewer.ip };
  }
  if (headers['cloudfront-viewer-asn'] && headers['cloudfront-viewer-asn'].value) {
    headers['x-sentomaru-edge-asn'] = { value: headers['cloudfront-viewer-asn'].value };
  }
  if (headers['cloudfront-viewer-ja4-fingerprint'] && /^[A-Za-z0-9_]{1,64}$/.test(headers['cloudfront-viewer-ja4-fingerprint'].value)) {
    headers['x-sentomaru-edge-ja4'] = { value: headers['cloudfront-viewer-ja4-fingerprint'].value.toLowerCase() };
  }

  return request;
}
