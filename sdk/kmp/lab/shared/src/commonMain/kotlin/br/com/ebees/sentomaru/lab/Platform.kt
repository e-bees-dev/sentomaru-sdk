package br.com.ebees.sentomaru.lab

/** HTTP do lab: `HttpURLConnection` no Android, `NSURLSession` no iOS. Zero dependência nova. */
expect fun platformLabHttp(): LabHttp

/** Uma linha de log: `logcat` no Android, `NSLog`/`println` no iOS. Já vem com a tag `SentomaruLab`. */
expect fun platformLog(line: String)
