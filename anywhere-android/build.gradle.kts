// Top-level build file
// AGP 9 has built-in Kotlin support: the org.jetbrains.kotlin.android plugin
// is gone, AGP pulls KGP itself (2.2.10 by default, see AGP 9.0 release
// notes). No explicit KGP pin — whatever AGP ships is what compiles.
plugins {
    id("com.android.application") version "9.5.1" apply false
    // Kotlin 2.0+ ships the Compose compiler with the Kotlin plugin itself;
    // must match the KGP version AGP pulls (2.2.10).
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.10" apply false
}
