// Núcleo sem Spring: extrator do envelope, cliente HTTP (java.net.http), tabela de decisão, ligação de token, validador de configuração
// e o repasse de inscrição/renovação. Única dependência de execução: jackson-databind (JSON).
val jackson = property("sentomaru.jacksonVersion") as String
val junit = property("sentomaru.junitVersion") as String

dependencies {
    api(platform("com.fasterxml.jackson:jackson-bom:$jackson"))
    api("com.fasterxml.jackson.core:jackson-databind")

    testImplementation(platform("org.junit:junit-bom:$junit"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "sentomaru-core" + property("sentomaru.artifactSuffix")
            pom {
                name.set("Sentomaru server adapter core (provisional name)")
                description.set("Adaptador de requisição: monta o envelope RFC 9421, chama o Sentomaru e traduz o veredito. " +
                    "A verificação criptográfica é feita pelo servidor Sentomaru, não por este pacote.")
            }
        }
    }
}
