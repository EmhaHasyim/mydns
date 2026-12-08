# MyDns Android — build & run (dev)

Prasyarat di mesin ini: NDK r28, Rust target `aarch64-linux-android` & `x86_64-linux-android`,
JDK 17+, Android SDK (platform-tools + emulator + satu system-image).

## 1. Bangun `.so` dan salin ke jniLibs

```powershell
$env:Path = "$env:LOCALAPPDATA\Android\Sdk\ndk\android-ndk-r28\toolchains\llvm\prebuilt\windows-x86_64\bin;$env:Path"

# arm64-v8a (perangkat fisik / ARM64 emulator)
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "aarch64-linux-android21-clang.cmd"  # .cmd wajib di Windows
cargo build -p mydns-android --target aarch64-linux-android --release
New-Item -ItemType Directory -Force android/app/src/main/jniLibs/arm64-v8a | Out-Null
Copy-Item target/aarch64-linux-android/release/libmydns_android.so android/app/src/main/jniLibs/arm64-v8a/

# x86_64 (emulator di host Windows x86)
$env:CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER = "x86_64-linux-android21-clang.cmd"
cargo build -p mydns-android --target x86_64-linux-android --release
New-Item -ItemType Directory -Force android/app/src/main/jniLibs/x86_64 | Out-Null
Copy-Item target/x86_64-linux-android/release/libmydns_android.so android/app/src/main/jniLibs/x86_64/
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
# Aktifkan dari UI (consent VPN), lalu uji resolusi DNS dari perangkat/emulator
# (VPN mengiklankan fd00::3:53 ke Android dan meneruskan ke core di [::1]:15353):
adb shell ping6 -c 1 example.com
```

Catatan:
- `mydns-profiles.txt` di `filesDir` menyimpan seluruh pilihan DNS yang tersimpan di UI Android.
- `mydns-dns.txt` hanya menyimpan **satu** upstream aktif yang dipilih (tanpa fallback otomatis), dan dibaca core sebagai override daftar upstream.
- PQC-only berlaku otomatis karena provider TLS yang sama (`mydns_core::pq`) dipakai JNI shim.
