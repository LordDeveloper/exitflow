# ExitFlow

ExitFlow داشبوردی برای مدیریت MikroTik RouterOS، اتصال‌های Mullvad و خروجی‌های VPN روی سرورهای لینوکس است. برنامهٔ دسکتاپ برای Windows و Debian/Ubuntu منتشر می‌شود. نسخهٔ وب نیز با اجرای سرویس محلی در مرورگر در دسترس است.

## دانلود

فایل‌های هر نسخه در [صفحهٔ انتشارهای GitHub](https://github.com/LordDeveloper/exitflow/releases) قرار می‌گیرند. پیوندهای زیر همیشه فایل آخرین انتشار را دریافت می‌کنند.

| سیستم‌عامل یا کاربرد | فایل | دانلود |
| --- | --- | --- |
| Windows 10/11، ۶۴ بیتی | نصب‌کنندهٔ دسکتاپ ExitFlow | [Exitflow-Windows-x64-Setup.exe](https://github.com/LordDeveloper/exitflow/releases/latest/download/Exitflow-Windows-x64-Setup.exe) |
| Debian/Ubuntu، پردازندهٔ x86-64 | بستهٔ دسکتاپ `.deb` | [exitflow-linux-amd64.deb](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-linux-amd64.deb) |
| Debian/Ubuntu، سرور x86-64 یا ARM64 | اسکریپت نصب Agent؛ معماری را خودکار تشخیص می‌دهد | [install-exitflow-agent.sh](https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh) |
| سرور Debian/Ubuntu، پردازندهٔ x86-64 | Agent مستقل سرور | [exitflow-agent-linux-amd64](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-agent-linux-amd64) |
| سرور Debian/Ubuntu، پردازندهٔ ARM64 | Agent مستقل سرور | [exitflow-agent-linux-arm64](https://github.com/LordDeveloper/exitflow/releases/latest/download/exitflow-agent-linux-arm64) |
| Linux، پردازندهٔ x86-64 | ابزار خط فرمان `mullvad-ping` | [mullvad-ping-linux-amd64](https://github.com/LordDeveloper/exitflow/releases/latest/download/mullvad-ping-linux-amd64) |
| Windows، پردازندهٔ x86-64 | ابزار خط فرمان `mullvad-ping` | [mullvad-ping-windows-amd64.exe](https://github.com/LordDeveloper/exitflow/releases/latest/download/mullvad-ping-windows-amd64.exe) |

برای نصب یک نسخهٔ مشخص، صفحهٔ [انتشارها](https://github.com/LordDeveloper/exitflow/releases) را باز کنید و فایل همان نسخه را دریافت کنید. انتشارهای قدیمی ممکن است همهٔ فایل‌های جدول را نداشته باشند.

## نصب برنامهٔ دسکتاپ

### Windows

فایل `Exitflow-Windows-x64-Setup.exe` را اجرا کنید. نصب‌کننده میان‌بر منوی Start را می‌سازد و برنامه را اجرا می‌کند. اگر Microsoft Edge WebView2 Runtime روی سیستم نصب نباشد، نصب‌کننده آن را دریافت و نصب می‌کند؛ برای این مرحله اتصال اینترنت لازم است.

### Debian و Ubuntu

بستهٔ `.deb` را دریافت و نصب کنید:

```sh
sudo apt install ./exitflow-linux-amd64.deb
```

برنامه را از فهرست برنامه‌ها یا با فرمان زیر اجرا کنید:

```sh
exitflow
```

بسته برای Debian/Ubuntu روی x86-64 ساخته می‌شود. وابستگی‌های کتابخانه‌ای هنگام نصب با `apt` نصب می‌شوند.

## نصب Agent روی سرور

Agent را روی Debian 12 یا جدیدتر، یا Ubuntu 22.04 یا جدیدتر با `systemd` نصب کنید. معماری‌های پشتیبانی‌شده x86-64 (`amd64`) و ARM64 هستند. سرور باید دسترسی root، اتصال اینترنت و پشتیبانی کرنل از WireGuard داشته باشد. برای ساخت خروجی SSTP، دسترسی به `/dev/ppp` نیز لازم است.

نصب آخرین نسخهٔ منتشرشده:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest
```

نصب یا ارتقا به نسخهٔ مشخص، برای نمونه `v1.2.43`:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- v1.2.43
```

همین فرمان نسخهٔ نصب‌شده را به نسخهٔ انتخاب‌شده ارتقا می‌دهد و تنظیمات و اطلاعات خروجی‌های موجود را نگه می‌دارد. اسکریپت معماری سرور را تشخیص می‌دهد، فایل را از انتشار همان نسخه دریافت می‌کند و پیش از نصب، checksum آن را بررسی می‌کند. نام باینری نصب‌شده `exitflow` و مسیر آن `/usr/local/sbin/exitflow` است.

نصب پیش‌فرض ابزارهای WireGuard، `iproute2` و `iptables` را آماده می‌کند، IPv4 forwarding را فعال می‌کند و ACCEL-PPP را برای SSTP در مسیر `/opt/exitflow-accel-ppp` می‌سازد. ساخت ACCEL-PPP ممکن است زمان‌بر باشد. اگر فقط WireGuard لازم است و نمی‌خواهید SSTP و ACCEL-PPP نصب شوند:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- latest --wireguard-only
```

برای نسخهٔ مشخص نیز آرگومان `latest` را با تگ انتشار جایگزین کنید؛ برای مثال:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- v1.2.43 --wireguard-only
```

### راه‌اندازی و اتصال سرور

پس از نصب، منوی مدیریت Agent را با فرمان زیر باز کنید:

```sh
sudo exitflow
```

در پایان نصب، لینک خصوصی ثبت سرور نمایش داده می‌شود. آن را در برنامهٔ ExitFlow از مسیر **مدیریت سرورها → افزودن سرور** وارد کنید. لینک شامل مشخصات اتصال و اثرانگشت گواهی HTTPS است؛ آن را محرمانه نگه دارید. اگر پنل مدیریت از بیرون سرور در دسترس نیست، پورت TCP انتخاب‌شده را در firewall یا پنل ارائه‌دهندهٔ VPS باز کنید.

Agent آدرس‌های IPv4 پیکربندی‌شده روی سرور را شناسایی می‌کند و برای هر آدرس یک خروجی WireGuard و یک خروجی SSTP می‌تواند بسازد. اختصاص آدرس‌های اضافی به سرور و تنظیم شبکهٔ ارائه‌دهنده بر عهدهٔ مدیر سرور است. پورت و پروتکل VPN انتخابی نیز باید در firewall ارائه‌دهنده مجاز باشد.

برای اعمال تغییرات فایل تنظیمات، آن را با دسترسی root ویرایش کنید:

```sh
sudoedit /etc/exitflow/.env
sudo exitflow restart
```

فرمان `restart` سرویس مدیریت HTTPS را با تنظیمات جدید راه‌اندازی می‌کند و لینک ثبت جدید را نمایش می‌دهد. اطلاعات و تنظیمات Agent در `/etc/exitflow` نگهداری می‌شوند.

### به‌روزرسانی Agent

برای به‌روزرسانی خودکار به آخرین نسخه، منوی Agent را باز کنید و گزینهٔ **7 · Update** را بزنید:

```sh
sudo exitflow
```

این گزینه آخرین نسخهٔ سازگار با معماری سرور را از GitHub دریافت و checksum آن را بررسی می‌کند. سپس فقط سرویس مدیریت Agent را راه‌اندازی مجدد می‌کند؛ سرویس‌های خروجی WireGuard و SSTP متوقف نمی‌شوند.

برای نصب نسخهٔ مشخص یا بازگشت به نسخه‌ای معین، از فرمان نصب نسخهٔ مشخص در بخش قبل استفاده کنید؛ برای مثال:

```sh
curl -fsSL https://github.com/LordDeveloper/exitflow/releases/latest/download/install-exitflow-agent.sh | sudo bash -s -- v1.2.43
```

اگر Agent از نسخه‌ای قدیمی‌تر از منوی Update نصب شده، یک بار اسکریپت نصب را اجرا کنید تا باینری و سرویس‌ها به ساختار فعلی منتقل شوند.

راهنمای کامل Agent، مدیریت خروجی‌ها و عیب‌یابی در [docs/SERVER_AGENT.md](docs/SERVER_AGENT.md) قرار دارد.

## به‌روزرسانی برنامهٔ دسکتاپ

در نسخهٔ دسکتاپ، از **منوی کاربر → به‌روزرسانی** برای بررسی نسخهٔ جدید استفاده کنید. اگر نسخه با برنامهٔ نصب‌شده سازگار باشد، فایل‌های تغییرکردهٔ داشبورد دریافت و برنامه بارگذاری مجدد می‌شود. تغییراتی که به اجزای دسکتاپ نیاز دارند با نصب‌کنندهٔ کامل منتشر می‌شوند؛ ExitFlow را ببندید و نصب‌کنندهٔ نسخهٔ جدید را اجرا کنید. داده‌های برنامه جدا از فایل‌های اجرایی ذخیره می‌شوند.

برای انتقال تنظیمات از داشبورد مرورگر به برنامهٔ دسکتاپ، از داشبورد قبلی پشتیبان بگیرید و آن را در نسخهٔ دسکتاپ بازیابی کنید. پس از بازیابی، گذرواژهٔ روتر را دوباره وارد کنید.

## قابلیت‌ها

- مدیریت RouterOS و دستگاه‌های متصل، اتصال‌های Mullvad و مسیرهای خروجی
- پیکربندی اتصال‌های SSTP روی RouterOS 7 و اختصاص خروجی به دستگاه‌ها
- ساخت خروجی‌های مستقل WireGuard و SSTP روی سرور لینوکس از طریق Agent
- مدیریت Agent از داشبورد ExitFlow یا منوی خط فرمان روی سرور
- اجرای داشبورد به‌صورت برنامهٔ دسکتاپ یا سرویس محلی در مرورگر

برای معماری SSTP و راه‌اندازی سمت سرور به [راهنمای معماری](docs/SSTP_ARCHITECTURE.md) و [راهنمای راه‌اندازی سرور](docs/SSTP_SERVER_SETUP.md) مراجعه کنید.

## اجرای داشبورد از کد منبع

برای اجرای نسخهٔ وب از مخزن:

```sh
python server.py
```

برای اجرای برنامهٔ دسکتاپ از کد منبع روی Linux، وابستگی‌های `requirements-desktop.txt` را در محیط مجازی Python نصب کنید و اجرا کنید:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-desktop.txt
python desktop.py
```

## مجوز و انتشارها

فایل‌های اجرایی و بسته‌ها در [GitHub Releases](https://github.com/LordDeveloper/exitflow/releases) منتشر می‌شوند. مخزن و کد منبع در [GitHub](https://github.com/LordDeveloper/exitflow) در دسترس‌اند.
