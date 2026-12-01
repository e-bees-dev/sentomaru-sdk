package br.com.ebees.sentomaru.eventlab

import android.content.pm.PackageManager
import java.security.MessageDigest

/**
 * Quem assinou o pacote instalado, como o servidor vê (`app_signing_digest`): SHA-256 de cada certificado de assinatura do APK
 * (`GET_SIGNING_CERTIFICATES`) e os pacotes que compartilham o UID. Só o hash do certificado público e nomes de pacote; nunca chave.
 */
object PackageSigning {
    fun sha256Hex(certDer: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(certDer).joinToString("") { "%02x".format(it) }

    /** Mesmo hash em pares separados por `:` (como o `apksigner` mostra). Os separadores impedem o `LabLog.scrub` de mascarar a sequência longa. */
    fun colonHex(hex: String): String = hex.chunked(2).joinToString(":")

    /** Pacote seguro para o log: só `[A-Za-z0-9._-]`, até 80 caracteres. */
    fun safeName(name: String): String = name.filter { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' }.take(80)

    /** Hashes SHA-256 (hex) dos certificados de assinatura de [pkg]; vazio se o pacote não existe ou não é visível. */
    @Suppress("DEPRECATION")
    fun certHashes(pm: PackageManager, pkg: String): List<String> = try {
        val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        (info.signingInfo?.apkContentsSigners ?: emptyArray()).map { sha256Hex(it.toByteArray()) }
    } catch (_: PackageManager.NameNotFoundException) { emptyList() } catch (_: RuntimeException) { emptyList() }

    /** Nomes dos pacotes que compartilham o [uid] (o do processo). */
    fun uidPackages(pm: PackageManager, uid: Int): List<String> = (pm.getPackagesForUid(uid) ?: emptyArray()).map(::safeName)
}
