# راهنمای سریع انتخاب نسخه WhiteDNS Desktop

اگر نمی‌دانید کدام فایل را باید دانلود کنید، از این راهنما استفاده کنید.
همه فایل‌ها را فقط از صفحه Release رسمی دانلود کنید:
<https://github.com/ZeroOrbitLabs/WhiteDNS-Desktop/releases/latest>
در نام فایل‌ها `<version>` یعنی شماره نسخه همان Release (مثلاً `1.4.25`).

## ویندوز

### بیشتر کاربران ویندوز

اگر کامپیوتر یا لپ‌تاپ شما ویندوز ۱۰ یا ۱۱ معمولی دارد و پردازنده آن Intel یا AMD است، این فایل را دانلود کنید:

`WhiteDNS-Desktop-<version>-windows-x64.zip`

### ویندوز روی ARM

فقط اگر دستگاه شما Windows on ARM است، مثل بعضی مدل‌های Snapdragon یا Surface Pro X، این فایل را دانلود کنید:

`WhiteDNS-Desktop-<version>-windows-arm64-windows-on-arm.zip`

اگر این نسخه را روی ویندوز معمولی Intel یا AMD اجرا کنید، پیام `This app can't run on your PC` می‌بینید.

## macOS

برای همه مک‌ها — Apple Silicon (M1 تا M4 و جدیدتر) و Intel — یک نسخه واحد وجود دارد:

`WhiteDNS-Desktop-<version>-macos-universal.dmg`

فایل ZIP هم‌نام (`macos-universal.zip`) هم همان برنامه است. حتماً فایل را از بخش Release دانلود کنید؛ پوشه خام `.app` را از Artifacts گیت‌هاب دانلود نکنید، چون ممکن است برنامه با پیام `The application can't be opened` باز نشود. برنامه امضای Apple (notarization) ندارد، پس هشدار «برنامه ناشناس» macOS طبیعی است.

## Linux

همه نسخه‌های لینوکس به GTK 3 و WebKitGTK 4.1 از خود توزیع نیاز دارند؛ نسخه جداگانه‌ای با پسوند `webkit41` وجود ندارد.

### ساده‌ترین گزینه برای Linux روی Intel/AMD

`WhiteDNS-Desktop-<version>-linux-amd64.AppImage`

بعد از دانلود، فایل را executable کنید و اجرا کنید. AppImage به اجزای پایه سیستم مثل kernel/glibc و در بعضی سیستم‌ها FUSE یا حالت extract نیاز دارد، اما به نصب بسته DEB یا RPM برنامه نیاز ندارد. برای ARM64 فایل AppImage منتشر نمی‌شود.

### Debian و Ubuntu

- Intel/AMD: ‏`WhiteDNS-Desktop-<version>-linux-amd64.deb`
- ARM64: ‏`WhiteDNS-Desktop-<version>-linux-arm64.deb`

### Fedora، RHEL، Rocky و توزیع‌های RPM

- Intel/AMD: ‏`WhiteDNS-Desktop-<version>-linux-amd64.rpm`
- ARM64: ‏`WhiteDNS-Desktop-<version>-linux-arm64.rpm`

### Arch Linux

- Intel/AMD: ‏`whitedns-desktop-<version>-1-x86_64.pkg.tar.zst`

### بسته عمومی Linux

- Intel/AMD: ‏`WhiteDNS-Desktop-<version>-linux-amd64.tar.gz`
- ARM64: ‏`WhiteDNS-Desktop-<version>-linux-arm64.tar.gz`

## راستی‌آزمایی دانلود

همراه هر Release فایل `SHA256SUMS.txt` هست. برای چک کردن سالم بودن فایل دانلودشده، در همان پوشه اجرا کنید:

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

(در macOS: ‏`shasum -a 256 -c --ignore-missing SHA256SUMS.txt`)

برای اطمینان از اینکه فایل واقعاً از ورک‌فلوی رسمی ریلیز آمده، attestation آن را هم می‌توانید چک کنید؛ دستور کامل در بخش «Verifying a download» در README اصلی هست.

## انتخاب سریع

- ویندوز معمولی Intel/AMD: ‏`windows-x64.zip`
- Windows on ARM: ‏`windows-arm64-windows-on-arm.zip`
- همه مک‌ها: ‏`macos-universal.dmg`
- لینوکس Intel/AMD با کمترین دردسر نصب: ‏`linux-amd64.AppImage`
- لینوکس Debian/Ubuntu: ‏`linux-amd64.deb` یا `linux-arm64.deb`
- توزیع‌های RPM: ‏`linux-amd64.rpm` یا `linux-arm64.rpm`
- Arch Linux: ‏`whitedns-desktop-<version>-1-x86_64.pkg.tar.zst`
