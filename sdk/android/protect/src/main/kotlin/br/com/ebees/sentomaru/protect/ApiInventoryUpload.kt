package br.com.ebees.sentomaru.protect

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.io.InputStream
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

/**
 * W-B13 phase 2 (w224-7): `sentomaru api-inventory` sends the API inventory of a backend to the Sentomaru (contracts/web/web-api-inventory-v1.md):
 * the `*-observed.json` file that `SentomaruApiDiscovery` writes and, optionally, the routes of the local OpenAPI (YAML or JSON), as
 * `POST /v1/{org}/{app}/{env}/web/api-inventory`. The client's backend gets no package and no new dependency: the CI sends it.
 *
 * Only the method and the route template leave the machine, plus the request counts the collector wrote. From the OpenAPI the command reads
 * the `paths` keys and their method keys and nothing else: descriptions, examples, schemas, servers and security never enter the body (they
 * may hold customer data). From the observed file it copies `method`, `path` (or `route`), `requests` and `documented` of each entry.
 *
 * Credential: [CiCredential] (`SENTOMARU_BUILDER_TOKEN`, the credential saved by `ci login`, or the CI's OIDC exchange), or the first line
 * of stdin with `--token-stdin`; never an argument. Address `SENTOMARU_API`. `--dry-run` prints the body and sends nothing (no credential,
 * no network).
 *
 * `--enumeration FILE` (w229, 0346, contract 1.1) adds the object-enumeration leads that the collector writes to `*-enumeration.json` when the
 * client turned them on with its own HMAC key: `{method, route, subjectDigest, distinctObjects}` each, never an object id. Off unless the flag
 * is given. Only the backend's `consumer` credential may send them (the server refuses them from the CI's), so a real upload with the flag
 * needs `--token-stdin`. A lead whose route the server would refuse (review EN1: `Orders({id})`, an accent, a space, `@`, a long route) is left out
 * and counted in `enumerationSkipped`, so one such route never takes the inventory down; any other bad lead refuses the file.
 *
 * Exit codes of this command: 0 sent (or dry run); 2 usage; 3 `input-format` / `input-too-large` (the observed file or the OpenAPI is not
 * what the contract takes); 8 `credential-missing` / `registry-unavailable` (no credential here; API unreachable, 5xx); 9 `upload-forbidden`
 * (401/403: credential refused, of another scope or kind, module off); 10 `upload-refused` (400/413/429: the server refused the content or
 * the rate of one upload per scope every 5 minutes).
 */
object ApiInventoryUpload {
    private val gson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()
    private val compact = GsonBuilder().disableHtmlEscaping().create()
    private val SCOPE = Regex("""\A([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})/([a-z0-9_-]{2,32})\z""")
    private val VALUED = setOf("--scope", "--observed", "--openapi", "--out", "--enumeration")
    private val FLAGS = setOf("--dry-run", "--token-stdin")
    const val SCHEMA = "sentomaru-api-inventory/1"
    /** The limits of ApiInventoryInput (the server): body, entries and declared routes. */
    const val MAX_BODY_BYTES = 524_288
    const val MAX_ENTRIES = 2000
    /** The observed or OpenAPI file is read only up to this size (a larger one is not an inventory). */
    private const val MAX_FILE_BYTES = 16L * 1024 * 1024
    val METHODS = listOf("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
    /** The limits of a lead on the server (ApiInventoryInput): leads per upload and distinct objects of one lead. */
    const val MAX_LEADS = 200
    const val MIN_OBJECTS = 20L
    const val MAX_OBJECTS = 1_000_000L
    private val SUBJECT_DIGEST = Regex("""\A[0-9a-f]{64}\z""")

    const val USAGE = "usage: sentomaru api-inventory --scope ORG/APP/ENV --observed FILE [--openapi FILE] [--enumeration FILE] [--dry-run] [--token-stdin] [--out FILE]"

    private val default: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER).build()

    /** Test seam: the HTTP client. */
    internal var client: HttpClient = default

    /** Test seam: stdin for `--token-stdin`. */
    internal var stdin: () -> InputStream = { System.`in` }

    fun run(args: List<String>, env: Map<String, String>, out: (String) -> Unit, err: (String) -> Unit): Int {
        if (args == listOf("--help") || args == listOf("-h")) { out(USAGE); return 0 }
        return try {
            val (o, flags) = parse(args)
            val scope = SCOPE.matchEntire(o.getValue("--scope"))?.destructured?.let { (a, b, c) -> Scope(a, b, c) }
                ?: throw ProtectException(ErrorCode.USAGE, "--scope must be org/app/env")
            val observedFile = File(o.getValue("--observed"))
            if (!observedFile.isFile) throw ProtectException(ErrorCode.USAGE, "--observed is not a file")
            val openApiFile = o["--openapi"]?.let(::File)
            if (openApiFile != null && !openApiFile.isFile) throw ProtectException(ErrorCode.USAGE, "--openapi is not a file")
            val enumerationFile = o["--enumeration"]?.let(::File)
            if (enumerationFile != null && !enumerationFile.isFile) throw ProtectException(ErrorCode.USAGE, "--enumeration is not a file")

            val observed = observed(read(observedFile, "--observed"))
            val declared = openApiFile?.let { OpenApiRoutes.read(read(it, "--openapi")) }
            val enumerationRead = enumerationFile?.let { enumeration(read(it, "--enumeration")) }
            val leads = enumerationRead?.leads
            val body = JsonObject().apply {
                addProperty("schema", SCHEMA)
                add("observed", observed.entries)
                if (declared != null) add("declared", JsonArray().apply { declared.forEach { add("${it.first} ${it.second}") } })
                // An empty file (no lead in the window) sends no block: the server refuses an empty list.
                if (leads != null && leads.size() > 0) add("enumeration", leads)
            }
            val bytes = compact.toJson(body).toByteArray(Charsets.UTF_8)
            if (bytes.size > MAX_BODY_BYTES)
                throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "the inventory is ${bytes.size} bytes, above the 512 KiB the server takes")

            val summary = linkedMapOf<String, Any?>("scope" to scope.toString(), "observedEntries" to observed.entries.size(),
                "skippedEntries" to observed.skipped, "declaredRoutes" to declared?.size, "bodyBytes" to bytes.size)
            if (enumerationRead != null) {
                summary["enumerationLeads"] = enumerationRead.leads.size()
                summary["enumerationSkipped"] = enumerationRead.skipped
            }
            if ("--dry-run" in flags) {
                // Nothing leaves the machine: the exact body is printed so the CI log shows what a real run would send.
                val text = gson.toJson(linkedMapOf("dryRun" to true) + summary + ("body" to body))
                o["--out"]?.let { write(File(it), text) }
                out(text)
                return 0
            }

            val api = Registry.address(env["SENTOMARU_API"])
            val token = if ("--token-stdin" in flags) stdinToken() else {
                CiCredential.present(env, scope)
                CiCredential.token(env, api, scope)
            }
            val uri = api.resolve("${api.path.trimEnd('/')}/v1/${scope.organization}/${scope.app}/${scope.environment}/web/api-inventory")
            val request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(60))
                .header("Authorization", "Bearer $token").header("Content-Type", "application/json").header("Accept", "application/json")
                .header("User-Agent", "sentomaru-cli/${Cli.BUILD}")
                .POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build()
            val response = try {
                client.send(request, HttpResponse.BodyHandlers.ofString())
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "interrupted")
            } catch (e: Exception) {
                throw ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "API unreachable (${e.javaClass.simpleName})")
            }
            val answer = runCatching { JsonParser.parseString(response.body()).takeIf { it.isJsonObject }?.asJsonObject }.getOrNull()
            if (response.statusCode() != 200) throw refusal(response.statusCode(), answer)
            val result = LinkedHashMap<String, Any?>(summary)
            for (name in listOf("observed", "hasSpec", "shadow", "zombie", "newShadow", "recorded", "capped", "discarded"))
                result[name] = answer?.get(name)?.takeIf { it.isJsonPrimitive }?.asJsonPrimitive?.let { p -> if (p.isBoolean) p.asBoolean else p.asNumber }
            answer?.get("enumeration")?.takeIf { it.isJsonObject }?.asJsonObject?.let { e ->
                result["enumeration"] = listOf("submitted", "recorded", "duplicate", "capped")
                    .associateWith { e.get(it)?.takeIf { v -> v.isJsonPrimitive && v.asJsonPrimitive.isNumber }?.asInt }
            }
            val text = gson.toJson(result)
            o["--out"]?.let { write(File(it), text) }
            out(text)
            0
        } catch (e: ProtectException) {
            err(gson.toJson(mapOf("code" to e.error.code, "detail" to e.detail)))
            e.error.exit
        } catch (e: Exception) {
            err(gson.toJson(mapOf("code" to ErrorCode.INTERNAL.code, "detail" to e.javaClass.simpleName)))
            ErrorCode.INTERNAL.exit
        }
    }

    private fun parse(args: List<String>): Pair<Map<String, String>, Set<String>> {
        val values = LinkedHashMap<String, String>()
        val flags = HashSet<String>()
        var i = 0
        while (i < args.size) {
            val a = args[i]
            if (a in FLAGS) {
                if (!flags.add(a)) throw ProtectException(ErrorCode.USAGE, "$a given twice")
                i++; continue
            }
            val v = args.getOrNull(i + 1)
            if (a !in VALUED) throw ProtectException(ErrorCode.USAGE, "unknown argument (see sentomaru api-inventory --help)")
            if (a in values || v == null || v.isEmpty() || v.startsWith("--")) throw ProtectException(ErrorCode.USAGE, "$a needs one value")
            values[a] = v; i += 2
        }
        for (required in listOf("--scope", "--observed"))
            if (required !in values) throw ProtectException(ErrorCode.USAGE, "$required is required")
        if ("--dry-run" in flags && "--token-stdin" in flags) throw ProtectException(ErrorCode.USAGE, "--token-stdin is for a real upload, not --dry-run")
        if ("--enumeration" in values && "--dry-run" !in flags && "--token-stdin" !in flags)
            throw ProtectException(ErrorCode.USAGE, "--enumeration needs the backend's consumer credential with --token-stdin (the CI credential is refused)")
        return values to flags
    }

    private fun read(file: File, option: String): String {
        if (file.length() > MAX_FILE_BYTES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "$option is above 16 MiB")
        val bytes = file.readBytes()
        val decoder = Charsets.UTF_8.newDecoder()
        return try {
            decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString().removePrefix("\uFEFF")
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw ProtectException(ErrorCode.INPUT_FORMAT, "$option is not UTF-8")
        }
    }

    private fun stdinToken(): String {
        val line = stdin().bufferedReader().readLine()?.trim().orEmpty()
        if (line.isEmpty()) throw ProtectException(ErrorCode.CREDENTIAL_MISSING, "--token-stdin: stdin has no credential")
        if (line.length > 512 || line.any { it.isWhitespace() || it.isISOControl() || it.code > 126 })
            throw ProtectException(ErrorCode.CREDENTIAL_MISSING, "--token-stdin: the first line of stdin is not a credential")
        return line
    }

    class Observed(val entries: JsonArray, val skipped: Int)

    /**
     * The collector's list, copied member by member: `method`, `path` or `route` (the name the file uses), `requests`, `documented`. An entry
     * that is not an object with those members (wrong type, a member the contract does not know) is skipped here and counted, never sent:
     * the server would discard it anyway, and an unknown member may carry something that is not a route.
     */
    internal fun observed(text: String): Observed {
        val root = try { JsonParser.parseString(text) } catch (e: Exception) { null }
        if (root == null || !root.isJsonArray) throw ProtectException(ErrorCode.INPUT_FORMAT, "--observed is not the JSON list SentomaruApiDiscovery writes")
        val entries = JsonArray()
        var skipped = 0
        for (item in root.asJsonArray) {
            val copy = entry(item)
            if (copy == null) skipped++ else entries.add(copy)
        }
        if (entries.size() > 2 * MAX_ENTRIES) throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "--observed has ${entries.size()} entries; the server keeps 2000 routes")
        return Observed(entries, skipped)
    }

    /**
     * The collector's `*-enumeration.json`, strictly: a list of at most [MAX_LEADS] objects with exactly `method`, `route`, `subjectDigest`
     * (64 lowercase hex: the client's HMAC of the account) and `distinctObjects` ([MIN_OBJECTS] to [MAX_OBJECTS]). A route the server would
     * refuse, or one without a parameter, leaves that lead out and counts it (EN1). Any other member (an object id, an account) or a bad value
     * refuses the file: nothing is sent half read.
     */
    class Enumeration(val leads: JsonArray, val skipped: Int)

    internal fun enumeration(text: String): Enumeration {
        val root = try { JsonParser.parseString(text) } catch (e: Exception) { null }
        if (root == null || !root.isJsonArray) throw ProtectException(ErrorCode.INPUT_FORMAT, "--enumeration is not the JSON list SentomaruApiDiscovery writes")
        val list = root.asJsonArray
        if (list.size() > MAX_LEADS) throw ProtectException(ErrorCode.INPUT_FORMAT, "--enumeration has ${list.size()} leads; the server takes $MAX_LEADS")
        val out = JsonArray()
        var skipped = 0
        list.forEachIndexed { index, item ->
            fun bad(): Nothing = throw ProtectException(ErrorCode.INPUT_FORMAT, "--enumeration lead #${index + 1} is not one the server takes")
            if (!item.isJsonObject) bad()
            val o = item.asJsonObject
            if (o.keySet() != setOf("method", "route", "subjectDigest", "distinctObjects")) bad()
            fun string(name: String) = o.get(name).takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: bad()
            val method = string("method").takeIf { it in METHODS } ?: bad()
            val route = RouteTemplate.normalize(string("route"))?.takeIf { '{' in it }
            val subject = string("subjectDigest").takeIf { SUBJECT_DIGEST.matches(it) } ?: bad()
            val count = o.get("distinctObjects").takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asString?.toLongOrNull()
                ?.takeIf { it in MIN_OBJECTS..MAX_OBJECTS } ?: bad()
            if (route == null) { skipped++; return@forEachIndexed }
            out.add(JsonObject().apply {
                addProperty("method", method); addProperty("route", route); addProperty("subjectDigest", subject); addProperty("distinctObjects", count)
            })
        }
        return Enumeration(out, skipped)
    }

    private fun entry(item: JsonElement): JsonObject? {
        if (!item.isJsonObject) return null
        val o = item.asJsonObject
        val name = when {
            o.has("path") && !o.has("route") -> "path"
            o.has("route") && !o.has("path") -> "route"
            else -> return null
        }
        if (o.keySet().any { it !in setOf("method", name, "requests", "documented") }) return null
        val method = o.get("method")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return null
        val route = o.get(name)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: return null
        val requests = o.get("requests")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asString?.toLongOrNull()
            ?.takeIf { it in 0..1_000_000_000_000 } ?: return null
        val documented = o.get("documented")
        if (documented != null && !(documented.isJsonPrimitive && documented.asJsonPrimitive.isBoolean)) return null
        if (method.length > 16 || route.length > 512) return null
        return JsonObject().apply {
            addProperty("method", method)
            addProperty(name, route)
            addProperty("requests", requests)
            if (documented != null) addProperty("documented", documented.asBoolean)
        }
    }

    private fun refusal(status: Int, answer: JsonObject?): ProtectException {
        val code = answer?.get("code")?.takeIf { it.isJsonPrimitive }?.asString?.takeIf { Regex("""\A[a-z0-9-]{1,48}\z""").matches(it) } ?: "http-$status"
        return when {
            status == 401 || status == 403 -> ProtectException(ErrorCode.UPLOAD_FORBIDDEN, "POST /web/api-inventory: $status $code")
            status == 400 || status == 413 || status == 429 -> ProtectException(ErrorCode.UPLOAD_REFUSED, "POST /web/api-inventory: $status $code")
            else -> ProtectException(ErrorCode.REGISTRY_UNAVAILABLE, "POST /web/api-inventory: $status $code")
        }
    }

    private fun write(file: File, text: String) {
        try {
            file.absoluteFile.parentFile?.mkdirs()
            file.writeText(text + "\n")
        } catch (e: Exception) {
            throw ProtectException(ErrorCode.OUTPUT_UNWRITABLE, "--out")
        }
    }
}

/**
 * The routes of an OpenAPI 3.x (or Swagger 2.0) document: `(METHOD, path)` for each method key under each `paths` key, in file order, without
 * repeats. Nothing else of the document is read. JSON is parsed whole; YAML is read line by line, only the `paths` block in block style (the
 * form every generator writes), so a description, an example or a server URL elsewhere is never parsed at all. A path item that is a `$ref`,
 * or a `paths` in flow style, is refused rather than read partly: a missing declared route would make an observed one look like a shadow.
 */
internal object OpenApiRoutes {
    private val METHODS = ApiInventoryUpload.METHODS.map { it.lowercase() }.toSet()
    /** Path item members that are not operations (OpenAPI 3.1 §4.8.9). */
    private val PATH_ITEM_OTHERS = setOf("summary", "description", "servers", "parameters", "trace")

    fun read(text: String): List<Pair<String, String>> {
        val routes = if (text.trimStart().startsWith("{")) json(text) else yaml(text)
        if (routes.size > ApiInventoryUpload.MAX_ENTRIES)
            throw ProtectException(ErrorCode.INPUT_TOO_LARGE, "--openapi declares ${routes.size} operations; the server takes 2000")
        routes.forEachIndexed { index, (_, path) ->
            if (RouteTemplate.normalize(path) == null)
                throw ProtectException(ErrorCode.INPUT_FORMAT, "--openapi path #${index + 1} is not a route template the server takes")
        }
        return routes
    }

    private fun bad(detail: String) = ProtectException(ErrorCode.INPUT_FORMAT, "--openapi: $detail")

    private fun json(text: String): List<Pair<String, String>> {
        val root = try { JsonParser.parseString(text) } catch (e: Exception) { throw bad("not JSON") }
        if (!root.isJsonObject) throw bad("not an OpenAPI document")
        val doc = root.asJsonObject
        if (!doc.has("openapi") && !doc.has("swagger")) throw bad("no openapi or swagger member")
        val paths = doc.get("paths") ?: return emptyList()
        if (!paths.isJsonObject) throw bad("paths is not an object")
        val out = LinkedHashSet<Pair<String, String>>()
        for ((path, item) in paths.asJsonObject.entrySet()) {
            if (path.startsWith("x-")) continue
            if (!item.isJsonObject) throw bad("a path item is not an object")
            for (member in item.asJsonObject.keySet()) {
                if (member == "\$ref") throw bad("a path item \$ref is not supported (inline the operations)")
                if (member.lowercase() in METHODS) out += member.uppercase() to path
            }
        }
        return out.toList()
    }

    private class Line(val number: Int, val indent: Int, val key: String?, val rest: String)

    private fun yaml(text: String): List<Pair<String, String>> {
        val lines = ArrayList<Line>()
        text.split("\n").forEachIndexed { index, raw ->
            val line = raw.removeSuffix("\r")
            val content = line.trimStart(' ')
            if (content.isEmpty() || content.startsWith("#")) return@forEachIndexed
            if (content.startsWith("\t") || line.takeWhile { it == ' ' || it == '\t' }.contains('\t')) throw bad("tab in indentation (line ${index + 1})")
            val (key, rest) = splitKey(content)
            lines += Line(index + 1, line.length - content.length, key, rest)
        }
        val top = lines.filter { it.indent == 0 }
        if (top.none { it.key == "openapi" || it.key == "swagger" }) throw bad("no openapi or swagger key at the top level")
        val start = lines.indexOfFirst { it.indent == 0 && it.key == "paths" }
        if (start < 0) return emptyList()
        val head = lines[start]
        val inline = head.rest.trim()
        if (inline == "{}") return emptyList()
        if (inline.isNotEmpty()) throw bad("paths in flow style is not supported (line ${head.number})")
        val block = lines.subList(start + 1, lines.size).takeWhile { it.indent > 0 }
        if (block.isEmpty()) return emptyList()
        val pathIndent = block.first().indent
        val out = LinkedHashSet<Pair<String, String>>()
        var path: String? = null
        var methodIndent = -1
        for (line in block) {
            when {
                line.indent < pathIndent -> throw bad("unexpected indentation (line ${line.number})")
                line.indent == pathIndent -> {
                    val key = line.key ?: throw bad("a path key is expected (line ${line.number})")
                    if (key.startsWith("x-")) { path = null; continue }
                    if (!key.startsWith("/")) throw bad("a path key must start with / (line ${line.number})")
                    val rest = line.rest.trim()
                    if (rest == "{}") { path = null; continue }
                    if (rest.isNotEmpty()) throw bad("a path item in flow style is not supported (line ${line.number})")
                    path = key
                    methodIndent = -1
                }
                path == null -> continue
                methodIndent < 0 || line.indent == methodIndent -> {
                    if (methodIndent < 0) methodIndent = line.indent
                    val key = line.key ?: throw bad("a path item member is expected (line ${line.number})")
                    if (key == "\$ref") throw bad("a path item \$ref is not supported (line ${line.number}; inline the operations)")
                    if (key.lowercase() in METHODS) out += key.uppercase() to path
                    else if (key !in PATH_ITEM_OTHERS && !key.startsWith("x-")) throw bad("unknown path item member (line ${line.number})")
                }
                line.indent < methodIndent -> throw bad("unexpected indentation (line ${line.number})")
                else -> Unit // inside an operation: never read
            }
        }
        return out.toList()
    }

    /** `key: rest`, with the key plain or quoted ('…' or "…", the only way a YAML key holds `{` or `:`); null key for a list item or a scalar line. */
    private fun splitKey(content: String): Pair<String?, String> {
        if (content.startsWith("- ") || content == "-") return null to content
        if (content.startsWith("'") || content.startsWith("\"")) {
            val q = content[0]
            val b = StringBuilder()
            var i = 1
            while (i < content.length) {
                val c = content[i]
                if (q == '\'' && c == '\'' && i + 1 < content.length && content[i + 1] == '\'') { b.append('\''); i += 2; continue }
                if (q == '"' && c == '\\' && i + 1 < content.length) { b.append(content[i + 1]); i += 2; continue }
                if (c == q) break
                b.append(c); i++
            }
            if (i >= content.length) return null to content
            val after = content.substring(i + 1)
            return if (after.startsWith(":") && (after.length == 1 || after[1] == ' ')) b.toString() to stripComment(after.substring(1)) else null to content
        }
        var i = 0
        while (i < content.length) {
            if (content[i] == ':' && (i + 1 == content.length || content[i + 1] == ' ')) {
                val key = content.substring(0, i).trimEnd()
                return (key.takeIf { it.isNotEmpty() }) to stripComment(content.substring(i + 1))
            }
            if (content[i] == ' ' && i + 1 < content.length && content[i + 1] == '#') break
            i++
        }
        return null to content
    }

    private fun stripComment(rest: String): String {
        val trimmed = rest.trim()
        if (trimmed.startsWith("#")) return ""
        val at = trimmed.indexOf(" #")
        return if (at >= 0 && !trimmed.startsWith("'") && !trimmed.startsWith("\"")) trimmed.substring(0, at) else trimmed
    }
}

/** The server's route normalization (ApiInventoryInput.NormalizeRoute), so the CLI refuses a declared route before the server answers 400. */
internal object RouteTemplate {
    private val PARAMETER_NAME = Regex("""\A\**([A-Za-z_][A-Za-z0-9_]{0,63})""")
    private val NORMALIZED = Regex("""\A/[A-Za-z0-9._~{}/-]{0,255}\z""")
    private val IDENTIFIER = Regex("""\A([0-9]+|[0-9A-Fa-f]{8}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{4}-?[0-9A-Fa-f]{12}|[0-9A-Fa-f]{24,})\z""")

    fun normalize(route: String?): String? {
        if (route == null || route.isEmpty() || route.length > 256) return null
        val text = if (route.startsWith("/")) route else "/$route"
        var normalized = reduce(text) ?: return null
        normalized = normalized.split("/").joinToString("/") { if (IDENTIFIER.matches(it)) "{id}" else it }
        if (normalized.length > 1) normalized = normalized.trimEnd('/')
        return normalized.takeIf { NORMALIZED.matches(it) && it.count { c -> c == '{' } == it.count { c -> c == '}' } }
    }

    private fun reduce(template: String): String? {
        val output = StringBuilder(template.length)
        var i = 0
        while (i < template.length) {
            val c = template[i]
            if (c == '}') return null
            if (c != '{') { output.append(c); i++; continue }
            if (i + 1 < template.length && template[i + 1] == '{') return null
            val name = PARAMETER_NAME.find(template.substring(i + 1)) ?: return null
            var j = i + 1 + name.value.length
            var closed = false
            while (j < template.length) {
                val t = template[j]
                if ((t == '{' || t == '}') && j + 1 < template.length && template[j + 1] == t) { j += 2; continue }
                if (t == '{') return null
                if (t == '}') { closed = true; break }
                j++
            }
            if (!closed) return null
            output.append('{').append(name.groupValues[1]).append('}')
            i = j + 1
        }
        return output.toString()
    }
}
