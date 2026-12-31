import org.jetbrains.dokka.gradle.tasks.DokkaGeneratePublicationTask
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    `java-library`
    kotlin("jvm") version "2.1.10"
    kotlin("plugin.serialization") version "2.1.10"
    id("org.jetbrains.dokka") version "2.0.0"
    `maven-publish`
    signing
}

group = "com.anonsession"
version = "0.3.2"

repositories {
    mavenCentral()
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")

    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
    withSourcesJar()
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xjsr305=strict")
    }
}

dokka {
    dokkaPublications.html {
        moduleName.set("AnonSession Kotlin SDK")
        moduleVersion.set(project.version.toString())
        failOnWarning.set(false)
    }
}

val dokkaJavadocJar by tasks.registering(Jar::class) {
    val dokkaHtmlTask = tasks.named<DokkaGeneratePublicationTask>("dokkaGeneratePublicationHtml")
    dependsOn(dokkaHtmlTask)
    archiveClassifier.set("javadoc")
    from(dokkaHtmlTask.flatMap { it.outputDirectory })
}

tasks.test {
    useJUnitPlatform()
    testLogging {
        events("passed", "skipped", "failed")
    }
}

publishing {
    repositories {
        maven {
            name = "CentralStaging"
            url = uri(layout.buildDirectory.dir("staging-deploy"))
        }
    }
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
            artifact(dokkaJavadocJar)
            artifactId = "anonsession-kotlin"

            pom {
                name.set("AnonSession Kotlin SDK")
                description.set(
                    "Official Kotlin/JVM SDK for AnonSession anonymous sessions, local JWKS verification " +
                        "(ES256, RS256, ML-DSA-44, ML-DSA-65), SHA-256 Proof-of-Work, and progressive account claims.",
                )
                url.set("https://anonsession.com")
                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                developers {
                    developer {
                        id.set("bytewaveco")
                        name.set("Bytewave")
                        url.set("https://github.com/bytewaveco")
                    }
                }
                scm {
                    url.set("https://github.com/bytewaveco/anonsession-sdk")
                    connection.set("scm:git:git://github.com/bytewaveco/anonsession-sdk.git")
                    developerConnection.set("scm:git:ssh://git@github.com/bytewaveco/anonsession-sdk.git")
                }
            }
        }
    }
}

signing {
    val signingKey = (findProperty("signingKey") as String?) ?: System.getenv("SIGNING_KEY")
    val signingPassword = (findProperty("signingPassword") as String?) ?: System.getenv("SIGNING_PASSWORD")
    if (!signingKey.isNullOrBlank() && !signingPassword.isNullOrBlank()) {
        useInMemoryPgpKeys(signingKey, signingPassword)
        sign(publishing.publications["mavenJava"])
    }
}
