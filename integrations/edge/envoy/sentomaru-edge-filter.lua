-- Plano 46 / W-B14 (#609): Envoy HTTP Lua filter for Sentomaru Shield Web.
-- Strips every client-sent X-Sentomaru-Edge-* header (the auth header included; only those: the SDK's other X-Sentomaru-* headers
-- pass untouched) and stamps the provider. The shared secret is
-- NOT set here: the route adds X-Sentomaru-Edge-Auth with request_headers_to_add after this filter ran
-- (sentomaru-edge-example.yaml), from the proxy's environment. Envoy alone has no JA4, ASN or bot score to forward, and the
-- raw X-Forwarded-For is client-controlled, so nothing else is stamped.

function envoy_on_request(request_handle)
  local headers = request_handle:headers()
  local to_remove = {}

  for k, _ in pairs(headers) do
    if string.sub(string.lower(k), 1, 17) == "x-sentomaru-edge-" then
      table.insert(to_remove, k)
    end
  end

  for _, k in ipairs(to_remove) do
    headers:remove(k)
  end

  headers:add("x-sentomaru-edge-provider", "envoy")
end
