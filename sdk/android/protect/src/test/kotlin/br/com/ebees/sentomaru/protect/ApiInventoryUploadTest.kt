package br.com.ebees.sentomaru.protect

import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList

/**
 * W-B13 phase 2 (w224-7): `sentomaru api-inventory` against a loopback stand-in of the Sentomaru API that records every request. The
 * OpenAPI fixtures carry customer-looking data in descriptions, examples, servers and schemas; none of it may reach the body.
 */
class ApiInventoryUploadTest {
    @get:Rule val tmp = TemporaryFolder()

    private class Seen(val path: String, val authorization: String?, val contentType: String?, val body: String)

    private lateinit var server: HttpServer
    private val seen = CopyOnWriteArrayList<Seen>()
    private var answer: Pair<Int, String> = 200 to """{"observed":3,"hasSpec":true,"shadow":1,"zombie":1,"newShadow":1,"recorded":1,"capped":0,"discarded":0}"""
    private val key = "ci-key-fixture-" + "k".repeat(20)
    private val originalStdin = ApiInventoryUpload.stdin

    /** Text that only lives where the command must not read: description, example, server, schema, security. */
    private val secrets = listOf("maria.silva@cliente.example", "123.456.789-09", "internal-db.cliente.local", "Bearer sk_live_fixture", "R$ 1.234,56")

    private val yaml = """
        |openapi: 3.0.1
        |info:
        |  title: Loja
        |  description: |
        |    Contato: maria.silva@cliente.example
        |    paths:
        |      /nao/e/rota:
        |        get: {}
        |  version: v1
        |servers:
        |  - url: https://internal-db.cliente.local/api   # servidor interno
        |paths:
        |  /orders/{id}:
        |    parameters:
        |      - name: id
        |        in: path
        |    get:
        |      summary: Pedido
        |      description: "CPF do titular: 123.456.789-09"
        |      responses:
        |        '200':
        |          description: ok
        |          content:
        |            application/json:
        |              example:
        |                total: R$ 1.234,56
        |                delete: true
        |    delete:
        |      responses: {}
        |  '/orders/{id}/items/{itemId:int}':
        |    post:
        |      requestBody:
        |        content:
        |          application/json:
        |            examples:
        |              one:
        |                value: { email: maria.silva@cliente.example }
        |  x-internal: {}
        |  "/health": {}
        |components:
        |  securitySchemes:
        |    key:
        |      description: Bearer sk_live_fixture
        |      type: http
        |""".trimMargin()

    private val json = """
        {"openapi":"3.1.0","info":{"title":"Loja","description":"maria.silva@cliente.example"},
         "servers":[{"url":"https://internal-db.cliente.local"}],
         "paths":{"/orders/{id}":{"parameters":[],"get":{"description":"123.456.789-09","responses":{"200":{"content":{"application/json":{"example":{"total":"R$ 1.234,56"}}}}}},
                  "delete":{}},
                  "/orders/{id}/items/{itemId:int}":{"post":{"summary":"Bearer sk_live_fixture"}},"x-tool":{}},
         "components":{"schemas":{"Pedido":{"example":{"email":"maria.silva@cliente.example"}}}}}
    """.trimIndent()

    private val observedText = """
        [
          {"method": "GET", "path": "/orders/{id:guid}", "requests": 12, "documented": true},
          {"method": "POST", "path": "/internal/debug", "requests": 1, "documented": false},
          {"method": "OTHER", "path": "(sem rota)", "requests": 3, "documented": false},
          {"method": "GET", "path": "/x", "requests": 2, "subjectRef": "maria.silva@cliente.example"},
          "not an entry",
          {"method": "GET", "path": "/y", "route": "/y", "requests": 1}
        ]
    """.trimIndent()

    @Before fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { x -> handle(x) }
        server.start()
    }

    @After fun stop() {
        server.stop(0)
        ApiInventoryUpload.stdin = originalStdin
    }

    private fun handle(x: HttpExchange) {
        seen += Seen(x.requestURI.path, x.requestHeaders.getFirst("Authorization"), x.requestHeaders.getFirst("Content-Type"),
            x.requestBody.readBytes().toString(Charsets.UTF_8))
        val bytes = answer.second.toByteArray()
        x.sendResponseHeaders(answer.first, bytes.size.toLong())
        x.responseBody.use { it.write(bytes) }
    }

    private val api get() = "http://127.0.0.1:${server.address.port}"
    /** No CI platform, no saved credential: only what each test adds. */
    private val bare get() = mapOf("SENTOMARU_API" to api, "SENTOMARU_CI_CREDENTIAL_FILE" to tmp.root.resolve("no-saved-credential.json").path)

    private data class Result(val exit: Int, val out: String, val err: String)

    private fun cli(vararg args: String, env: Map<String, String> = bare + ("SENTOMARU_BUILDER_TOKEN" to key)): Result {
        val out = StringBuilder(); val err = StringBuilder()
        val exit = Cli.run(args.toList(), env, { out.append(it).append('\n') }, { err.append(it).append('\n') })
        return Result(exit, out.toString(), err.toString())
    }

    private fun file(name: String, text: String) = tmp.root.resolve(name).apply { writeText(text) }

    private fun upload(spec: String? = yaml, specName: String = "openapi.yaml", vararg extra: String, env: Map<String, String>? = null): Result {
        val args = mutableListOf("api-inventory", "--scope", "ebees/loja/hml", "--observed", file("api-discovery-observed.json", observedText).path)
        if (spec != null) args += listOf("--openapi", file(specName, spec).path)
        args += extra
        return if (env == null) cli(*args.toTypedArray()) else cli(*args.toTypedArray(), env = env)
    }

    private fun assertNoSecret(text: String) = secrets.forEach { assertFalse("leaked: $it", it in text) }

    @Test fun the_dry_run_shows_the_exact_body_and_sends_nothing_even_without_a_credential() {
        val r = upload(extra = arrayOf("--dry-run"), env = bare)
        assertEquals(r.err, 0, r.exit)
        assertTrue(seen.isEmpty())
        val out = JsonParser.parseString(r.out).asJsonObject
        assertTrue(out.get("dryRun").asBoolean)
        val body = out.getAsJsonObject("body")
        assertEquals(setOf("schema", "observed", "declared"), body.keySet())
        assertEquals("sentomaru-api-inventory/1", body.get("schema").asString)
        assertEquals(listOf("GET /orders/{id}", "DELETE /orders/{id}", "POST /orders/{id}/items/{itemId:int}"), body.getAsJsonArray("declared").map { it.asString })
        // 3 collector entries copied (the "(sem rota)" label included, which the server counts); skipped and never sent: one with a member the
        // contract does not know (subjectRef), one that is not an object, one with both path and route.
        assertEquals(3, out.get("observedEntries").asInt)
        assertEquals(3, out.get("skippedEntries").asInt)
        assertNoSecret(r.out)
        assertFalse("subjectRef" in r.out)
    }

    @Test fun a_json_openapi_gives_the_same_routes_and_nothing_else() {
        val r = upload(json, "openapi.json", "--dry-run", env = bare)
        assertEquals(r.err, 0, r.exit)
        val body = JsonParser.parseString(r.out).asJsonObject.getAsJsonObject("body")
        assertEquals(listOf("GET /orders/{id}", "DELETE /orders/{id}", "POST /orders/{id}/items/{itemId:int}"), body.getAsJsonArray("declared").map { it.asString })
        assertNoSecret(r.out)
    }

    @Test fun without_an_openapi_nothing_is_declared() {
        val r = upload(null, extra = arrayOf("--dry-run"), env = bare)
        assertEquals(r.err, 0, r.exit)
        assertNull(JsonParser.parseString(r.out).asJsonObject.getAsJsonObject("body").get("declared"))
    }

    @Test fun a_real_upload_posts_the_same_body_with_the_ci_key_and_prints_the_server_counts() {
        val r = upload()
        assertEquals(r.err, 0, r.exit)
        val call = seen.single()
        assertEquals("/v1/ebees/loja/hml/web/api-inventory", call.path)
        assertEquals("Bearer $key", call.authorization)
        assertEquals("application/json", call.contentType)
        assertNoSecret(call.body)
        val sent = JsonParser.parseString(call.body).asJsonObject
        assertEquals(setOf("schema", "observed", "declared"), sent.keySet())
        sent.getAsJsonArray("observed").forEach { assertTrue(it.asJsonObject.keySet() - setOf("method", "path", "route", "requests", "documented") == emptySet<String>()) }
        val out = JsonParser.parseString(r.out).asJsonObject
        assertEquals(1, out.get("shadow").asInt)
        assertTrue(out.get("hasSpec").asBoolean)
        assertFalse(key in r.out + r.err)
    }

    @Test fun the_token_can_come_from_stdin_and_never_from_an_argument() {
        ApiInventoryUpload.stdin = { ByteArrayInputStream("$key\n".toByteArray()) }
        val r = upload(extra = arrayOf("--token-stdin"), env = bare)
        assertEquals(r.err, 0, r.exit)
        assertEquals("Bearer $key", seen.single().authorization)
        val asArgument = upload(extra = arrayOf("--token", key), env = bare)
        assertEquals(2, asArgument.exit)
        assertTrue(asArgument.err, "usage" in asArgument.err)
        ApiInventoryUpload.stdin = { ByteArrayInputStream(ByteArray(0)) }
        assertEquals(8, upload(extra = arrayOf("--token-stdin"), env = bare).exit)
    }

    @Test fun no_credential_is_exit_8_before_any_request() {
        val r = upload(env = bare)
        assertEquals(8, r.exit)
        assertTrue(r.err, "credential-missing" in r.err)
        assertTrue(seen.isEmpty())
    }

    @Test fun a_refused_credential_is_exit_9() {
        for ((status, code) in listOf(401 to "workload-required", 403 to "workload-scope", 403 to "module-disabled")) {
            answer = status to """{"code":"$code"}"""
            val r = upload()
            assertEquals(r.err, 9, r.exit)
            assertTrue(r.err, "upload-forbidden" in r.err && code in r.err)
        }
    }

    @Test fun a_refused_content_or_rate_is_exit_10() {
        for ((status, code) in listOf(400 to "api-inventory-format", 413 to "api-inventory-too-large", 429 to "api-inventory-rate-limited")) {
            answer = status to """{"code":"$code"}"""
            val r = upload()
            assertEquals(r.err, 10, r.exit)
            assertTrue(r.err, "upload-refused" in r.err && code in r.err)
        }
    }

    @Test fun an_unavailable_api_is_exit_8() {
        answer = 503 to """{"code":"api-inventory-unavailable"}"""
        val r = upload()
        assertEquals(8, r.exit)
        assertTrue(r.err, "registry-unavailable" in r.err)
    }

    @Test fun an_invalid_file_is_exit_3_and_nothing_is_sent() {
        val cases = listOf(
            "observed not a list" to listOf("--observed", file("bad-observed.json", """{"observed":[]}""").path),
            "observed not json" to listOf("--observed", file("bad-observed.txt", "GET /orders").path),
            "openapi without openapi key" to listOf("--openapi", file("no-key.yaml", "paths:\n  /a:\n    get: {}\n").path),
            "openapi path item ref" to listOf("--openapi", file("ref.yaml", "openapi: 3.0.0\npaths:\n  /a:\n    \$ref: '#/components/pathItems/a'\n").path),
            "openapi flow paths" to listOf("--openapi", file("flow.yaml", "openapi: 3.0.0\npaths: {/a: {get: {}}}\n").path),
            "openapi path with a query" to listOf("--openapi", file("query.json", """{"openapi":"3.0.0","paths":{"/a?b=1":{"get":{}}}}""").path),
            "openapi path with an email" to listOf("--openapi", file("email.json", """{"openapi":"3.0.0","paths":{"/users/maria@cliente.example":{"get":{}}}}""").path),
            "openapi not utf-8" to listOf("--openapi", tmp.root.resolve("latin1.yaml").apply { writeBytes(byteArrayOf(0x6f, 0x70, 0xe9.toByte())) }.path),
        )
        for ((name, args) in cases) {
            val observed = if ("--observed" in args) emptyList() else listOf("--observed", file("ok-observed.json", "[]").path)
            val r = cli("api-inventory", "--scope", "ebees/loja/hml", *(observed + args).toTypedArray())
            assertEquals(name + ": " + r.err, 3, r.exit)
            assertTrue(name, "input-format" in r.err)
        }
        assertTrue(seen.isEmpty())
    }

    @Test fun usage_errors_are_exit_2() {
        assertEquals(2, cli("api-inventory", "--observed", file("o.json", "[]").path).exit)
        assertEquals(2, cli("api-inventory", "--scope", "Ebees/loja", "--observed", file("o2.json", "[]").path).exit)
        assertEquals(2, cli("api-inventory", "--scope", "ebees/loja/hml", "--observed", tmp.root.resolve("missing.json").path).exit)
        assertEquals(2, cli("api-inventory", "--scope", "ebees/loja/hml", "--observed", file("o3.json", "[]").path, "--dry-run", "--token-stdin").exit)
        assertEquals(0, cli("api-inventory", "--help").exit)
    }

    @Test fun a_body_above_512_kib_is_refused_here() {
        val big = (1..1900).joinToString(",", "[", "]") { """{"method":"GET","path":"/r$it/${"a".repeat(250)}","requests":1}""" }
        val r = cli("api-inventory", "--scope", "ebees/loja/hml", "--observed", file("big.json", big).path, "--dry-run")
        assertEquals(r.err, 3, r.exit)
        assertTrue(r.err, "input-too-large" in r.err)
    }

    @Test fun the_route_normalization_is_the_servers() {
        // The cases of ApiInventoryInputTests on the server: the CLI refuses before the server answers 400.
        assertEquals("/orders/{id}", RouteTemplate.normalize("/orders/{id:guid}"))
        assertEquals("/a/{id}/{rest}", RouteTemplate.normalize("/a/{id?}/{**rest}"))
        assertEquals("/y/{year}", RouteTemplate.normalize("/y/{year:regex(^\\d{{4}}$)}"))
        assertEquals("/orders/{id}", RouteTemplate.normalize("/orders/123/"))
        assertEquals("/u/{id}", RouteTemplate.normalize("/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301"))
        assertNull(RouteTemplate.normalize("/a?b=1"))
        assertNull(RouteTemplate.normalize("/a/{"))
        assertNull(RouteTemplate.normalize("/a/}"))
        assertNull(RouteTemplate.normalize("/u/maria@cliente.example"))
        assertNull(RouteTemplate.normalize("/a b"))
    }

    private val digest = "ab".repeat(32)
    private val leadsText = """[{"method":"GET","route":"/orders/{id:guid}","subjectDigest":"$digest","distinctObjects":37}]"""

    @Test fun enumeration_is_sent_only_when_asked_with_the_backend_credential_and_carries_no_object() {
        answer = 200 to """{"observed":3,"hasSpec":true,"shadow":1,"zombie":1,"newShadow":1,"recorded":1,"capped":0,"discarded":0,"enumeration":{"submitted":1,"recorded":1,"duplicate":0,"capped":0}}"""
        // without the flag no block, even when the collector wrote the file next to the observed one
        file("api-discovery-enumeration.json", leadsText)
        assertEquals(0, upload().exit)
        assertFalse("enumeration" in seen.single().body)
        // with the flag and the CI credential: refused here, nothing sent
        val ci = upload(extra = arrayOf("--enumeration", tmp.root.resolve("api-discovery-enumeration.json").path))
        assertEquals(2, ci.exit)
        assertEquals(1, seen.size)
        // with the backend credential on stdin: the block goes, the route normalized, and the server counts come back
        ApiInventoryUpload.stdin = { ByteArrayInputStream("$key\n".toByteArray()) }
        val r = upload(extra = arrayOf("--enumeration", tmp.root.resolve("api-discovery-enumeration.json").path, "--token-stdin"), env = bare)
        assertEquals(r.err, 0, r.exit)
        val sent = JsonParser.parseString(seen.last().body).asJsonObject.getAsJsonArray("enumeration").single().asJsonObject
        assertEquals(setOf("method", "route", "subjectDigest", "distinctObjects"), sent.keySet())
        assertEquals("/orders/{id}", sent.get("route").asString)
        assertEquals(37L, sent.get("distinctObjects").asLong)
        assertTrue(r.out, "\"enumerationLeads\": 1" in r.out)
        assertTrue(r.out, "\"recorded\": 1" in r.out)
        // an empty file sends no block
        file("empty.json", "[]")
        ApiInventoryUpload.stdin = { ByteArrayInputStream("$key\n".toByteArray()) }
        assertEquals(0, upload(extra = arrayOf("--enumeration", tmp.root.resolve("empty.json").path, "--token-stdin"), env = bare).exit)
        assertFalse("enumeration\":" in seen.last().body)
    }

    @Test fun a_bad_lead_refuses_the_whole_file_with_exit_3_and_nothing_is_sent() {
        for (bad in listOf(
            """[{"method":"GET","route":"/orders/{id}","subjectDigest":"$digest","distinctObjects":37,"objectId":"order-1"}]""",
            """[{"method":"GET","route":"/orders/{id}","subjectDigest":"maria.silva@cliente.example","distinctObjects":37}]""",
            """[{"method":"GET","route":"/orders/{id}","subjectDigest":"${digest.uppercase()}","distinctObjects":37}]""",
            """[{"method":"GET","route":"/orders/{id}","subjectDigest":"$digest","distinctObjects":19}]""",
            """[{"method":"TRACE","route":"/orders/{id}","subjectDigest":"$digest","distinctObjects":37}]""",
            "[" + List(201) { """{"method":"GET","route":"/o/{id}","subjectDigest":"$digest","distinctObjects":20}""" }.joinToString(",") + "]",
        )) {
            val r = upload(extra = arrayOf("--enumeration", file("bad.json", bad).path, "--dry-run"))
            assertEquals(bad.take(80), 3, r.exit)
            assertFalse("maria" in r.err)
        }
        assertTrue(seen.isEmpty())
    }

    @Test fun a_lead_on_a_route_the_server_refuses_is_left_out_and_counted_and_the_rest_goes() {
        // review EN1: OData style, accent, space, @, a long route, no parameter; next to one good lead
        val routes = listOf("/Orders({id})", "/pedidos/ação/{id}", "/a b/{id}", "/u@x/{id}", "/" + "a".repeat(300) + "/{id}", "/orders")
        val text = "[" + (routes.map { """{"method":"GET","route":"$it","subjectDigest":"$digest","distinctObjects":30}""" } +
            """{"method":"GET","route":"/orders/{id}","subjectDigest":"$digest","distinctObjects":40}""").joinToString(",") + "]"
        val r = upload(extra = arrayOf("--enumeration", file("mixed.json", text).path, "--dry-run"))
        assertEquals(r.err, 0, r.exit)
        assertTrue(r.out, "\"enumerationLeads\": 1" in r.out)
        assertTrue(r.out, "\"enumerationSkipped\": 6" in r.out)
        assertFalse(r.out, "Orders(" in r.out || "ação" in r.out || "u@x" in r.out)
    }
}
