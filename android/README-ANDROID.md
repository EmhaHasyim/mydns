# MyDns Android — build & run (dev)

Prasyarat di mesin ini: NDK r28, Rust target `aarch64-linux-android`,
JDK 17+, Android SDK (platform-tools + emulator + satu system-image).

## 1. Bangun `.so` dan salin ke jniLibs

```powershell
$env:Path = "$env:LOCALAPPDATA\Android\Sdk\ndk\android-ndk-r28\toolchains\llvm\prebuilt\windows-x86_64\bin;$env:Path"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "aarch64-linux-android21-clang.cmd"  # .cmd wajib di Windows
cargo build -p mydns-android --target aarch64-linux-android --release
New-Item -ItemType Directory -Force android/app/src/main/jniLibs/arm64-v8a | Out-Null
Copy-Item target/aarch64-linux-android/release/libmydns_android.so android/app/src/main/jniLibs/arm64-v8a/
```

## 2. Bangun APK

```powershell
cd android
# Buat wrapper sekali saja (butuh java di PATH):
gradle wrapper --gradle-version 8.9 --distribution-type bin
./gradlew assembleDebug
```

## 3. Emulator + install + uji

```powershell
# Buat AVD sekali:
avdmanager create avd -n mydns -k "system-images;android-35;google_apis;arm64-v8a"
emulator -avd mydns &
adb wait-for-device
adb install app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.mydns/.MainActivity
# Aktifkan dari UI (consent VPN), lalu uji:
adb shell dig @127.0.0.1 example.com A
```

Catatan: `mydns-dns.txt` yang diedit di UI disimpan di
`filesDir` aplikasi dan dibaca core sebagai override daftar upstream
(format sama seperti Windows). PQC-only berlaku otomatis karena
provider TLS yang sama dipakai JNI shim.
