// Starter Spring Boot 3.x (Servlet / Spring MVC): auto-configuração, anotação @SentomaruIntegrity, wrapper de corpo cru e rotas de
// repasse. O Spring e o Micrometer são compileOnly: o consumidor já os traz.
val boot = property("sentomaru.springBootVersion") as String
val junit = property("sentomaru.junitVersion") as String

dependencies {
    api(project(":sentomaru-core"))
    // O BOM só dá versões à compilação e aos testes: não vai ao POM publicado (o consumidor já tem o Spring Boot dele).
    compileOnly(platform("org.springframework.boot:spring-boot-dependencies:$boot"))

    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("org.springframework.boot:spring-boot")
    compileOnly("org.springframework:spring-webmvc")
    compileOnly("jakarta.servlet:jakarta.servlet-api")
    compileOnly("org.springframework.security:spring-security-oauth2-resource-server")
    compileOnly("io.micrometer:micrometer-core")
    compileOnly("org.slf4j:slf4j-api")

    testImplementation(platform("org.springframework.boot:spring-boot-dependencies:$boot"))
    testImplementation("org.springframework.boot:spring-boot-starter-web")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.springframework.security:spring-security-oauth2-resource-server")
    testImplementation("org.springframework.security:spring-security-oauth2-jose")
    testImplementation("org.springframework.security:spring-security-config")
    testImplementation("org.springframework.security:spring-security-test")
    testImplementation("io.micrometer:micrometer-core")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "sentomaru-spring-boot-starter" + property("sentomaru.artifactSuffix")
            pom {
                name.set("Sentomaru Spring Boot starter (provisional name)")
                description.set("Starter Spring Boot do adaptador Sentomaru. A verificação criptográfica é feita pelo servidor Sentomaru, " +
                    "não por este pacote.")
            }
        }
    }
}
