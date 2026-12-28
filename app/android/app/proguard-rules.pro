# Keep ZXing-C++ JNI bridge classes invoked from native libzxing_android.so
-keep class zxingcpp.** { *; }

# Keep AdSinkDNS Rust JNI bridge class and native entrypoints
-keep class com.adsinkdns.app.VpnRustBridge { *; }
