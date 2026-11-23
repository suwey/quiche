# Keep JNI bridge classes - Rust calls them by exact name
-keep class com.anywhere.android.EngineBridge { *; }
-keep class com.anywhere.android.ProxyVpnService { *; }

# Keep classes referenced by JNI (protect method, onEngineRestart)
-keepclassmembers class com.anywhere.android.ProxyVpnService {
    public boolean protect(int);
    public void onEngineRestart();
}

# Compose ships its own consumer R8 rules; a blanket -keep here only pins
# every library class against shrinking.
-dontwarn androidx.compose.**

# Rust .so is not affected by ProGuard, but keep native method declarations
-keepclasseswithmembernames class * {
    native <methods>;
}
