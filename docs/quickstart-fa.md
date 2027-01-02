# TapikProbe — راهنمای سریع آزمایشگاهی / Local lab quick start

**مبنای این راهنما:** کد یکپارچهٔ `5de1d01069591f11a1eb83ca29e447bba546e0a2`، آزمایشگاه محلی (نه نسخه عملیاتی). Node.js 24 پایدار توصیه می‌شود (حداقل 22.13). تمام فرمان‌ها از پوشه ریشه مخزن اجرا می‌شوند. وابستگی خارجی npm ندارد؛ آزمون TLS به OpenSSL CLI نیاز دارد. Windows واقعی، مدل خارجی و نصب عملیاتی هنوز پذیرش نشده‌اند.

## ۱. کنترل مقدماتی (Windows و Linux)

```text
node --version
node src/agent-launcher.mjs --check http://127.0.0.1:8787
node --test test/hub.test.mjs test/agent-lab.test.mjs test/agent-launcher.test.mjs test/agent-health.test.mjs test/mcp-readonly.test.mjs test/mcp-granted-lab.test.mjs
```

نتیجه مستند روی همین مبنا در Linux/Node 24.24.0: پیش‌بررسی موفق و ۲۹ آزمون هدفمند موفق، بدون شکست یا skip. این نتیجه Windows نیست.

این پیش‌بررسی SQLite واقعی را در حافظه کنترل می‌کند و اتصال شبکه ندارد. آزمون‌های فوق Hub و MCP مصنوعی را روی loopback اجرا می‌کنند. برای همه آزمون‌ها از `npm test` پس از فراهم بودن OpenSSL استفاده کنید؛ خطای محیط یا آزمون را به‌عنوان موفقیت گزارش نکنید.

## ۲. اجرای Hub در پیش‌زمینه

یک توکن تصادفی مستقل با ۳۲ بایت در قالب base64url از ابزار محلی مورد اعتماد خود تهیه و در محل امن نگه دارید. برای تولید خودکار در همین نشست، مقدار را فقط در متغیر فرایند قرار دهید (نه خروجی ترمینال). از نشست مشترک، ضبط ترمینال، trace و تاریخچه شامل توکن استفاده نکنید. پیش‌فرض Hub حافظه‌ای است و پس از توقف، ثبت‌ها از بین می‌روند.

**Linux / Bash:**

```bash
export TAPIKPROBE_ADMIN_TOKEN="$(node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))")"
unset TAPIKPROBE_STATE_FILE
export TAPIKPROBE_PORT=8787
npm start
unset TAPIKPROBE_ADMIN_TOKEN
```

**Windows / PowerShell عادی (بدون Administrator):**

```powershell
$env:TAPIKPROBE_ADMIN_TOKEN = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))"
Remove-Item Env:TAPIKPROBE_STATE_FILE -ErrorAction SilentlyContinue
$env:TAPIKPROBE_PORT = '8787'
try { node .\src\hub.mjs } finally { Remove-Item Env:TAPIKPROBE_ADMIN_TOKEN -ErrorAction SilentlyContinue }
```

این مثال‌ها توکن تصادفی همان نشست را بدون نمایش تولید می‌کنند. برای مدیریت از نشست دوم، از قبل توکن تصادفی آزمایشگاهی منتخب اپراتور را با سازوکار مدیریت راز محلی امن به هر دو فرایند بدهید؛ اگر توکن در نشست اول تولید و نگهداری نشده است، برای دریافتش سراغ خواندن محیط فرایند دیگری نروید. Hub را متوقف و با توکن منتخب جدید از نو آغاز کنید. متغیر محیطی راز در حافظه فرایند و فرایند فرزند قرار می‌گیرد و جای خزانهٔ امن نیست. برای آزمون کامل ثبت، به جای خط تولید توکن در فرمان بالا، در Bash از `read -rs -p 'Lab admin token: ' TAPIKPROBE_ADMIN_TOKEN; printf '\\n'; export TAPIKPROBE_ADMIN_TOKEN` و در PowerShell با `Read-Host -AsSecureString` و الگوی تبدیل حافظه‌ای BSTR در راهنمای Windows استفاده کنید؛ توکن آزمایشگاهی منتخب را از خزانه محلی وارد کنید. هیچ راز واقعی در متن فرمان قرار ندهید.

از ترمینال دوم:

```text
node src/agent-health.mjs --check http://127.0.0.1:8787
```

انتظار: `hub: reachable`، `runtime.sqlite: ok` و `enrollment: not_checked`. سلامت Hub، ثبت و احراز هویت Agent را اثبات نمی‌کند. Hub با Ctrl+C متوقف می‌شود. در صورت نیاز به آزمایش SQLite ماندگار فقط پس از مطالعه سیاست ACL و بازیابی در [README](../README.md) عمل کنید؛ این راهنما از حالت موقت استفاده می‌کند.

## ۳. ثبت Agent با دعوت‌نامه یک‌بارمصرف

اپراتور مجاز از یک کلاینت API محلی مورد اعتماد، با توکن مدیریتی همان Hub و JSON زیر، دعوت بسازد؛ کلاینت نباید پاسخ شامل دعوت یا Authorization را چاپ، ذخیره یا به مدل منتقل کند:

```text
POST http://127.0.0.1:8787/v1/invitations
Authorization: Bearer <admin token from trusted local secret storage>
Content-Type: application/json
{"label":"Lab device"}
```

دعوت فقط ۱۰ دقیقه اعتبار دارد و یک‌بار مصرف است. آن را از مسیر امن محلی به اپراتور Agent بدهید. اجرای Agent در همان سیستم و در پیش‌زمینه است؛ توکن دستگاه فقط در حافظه نگهداری می‌شود.

**Linux / Bash (بدون راز در argv یا تاریخچه):**

```bash
read -r -p 'Local lab enrollment only. Type YES: ' consent
if [ "$consent" = YES ]; then
  read -rs -p 'One-time invitation: ' invite
  printf '\n'
  printf '%s\n' "$invite" self quit | node src/agent-launcher.mjs --consent http://127.0.0.1:8787
  unset invite
fi
```

**Windows / PowerShell:** بلوک تأیید YES، دریافت دعوت با `Read-Host -AsSecureString` و ارسال private stdin در [راهنمای Windows](windows-agent-launcher.md#explicitly-approved-foreground-session) را اجرا کنید. دعوت را در آرگومان فرمان ننویسید. خروجی باید رخداد enrolled و self به همراه شناسهٔ آزمایشگاهی باشد؛ هیچ توکنی چاپ نمی‌شود.

`quit` فقط نشست حافظه‌ای Agent را می‌بندد؛ رکورد Hub باقی می‌ماند. اپراتور مجاز برای حذف آن از `DELETE /v1/devices/:id` با شناسه واقعی و توکن مدیریتی استفاده کند؛ یا با توقف Hub حافظه‌ای کل آزمایش پایان می‌یابد. ثبت/چرخش نامطمئن را خودکار تکرار نکنید. این Agent سرویس سیستم‌عامل یا برنامه کنترل از راه دور نیست.

## ۴. MCP محلی

آزمایشگاه ثابت MCP فقط یک دستگاه مشخص را با credential دستگاه می‌خواند، نه با توکن مدیر. **Agent خط فرمان توکن دستگاه را صادر نمی‌کند**؛ برای اجرای مستقل MCP باید اپراتور از فرایند ثبت مجاز جداگانه (`POST /v1/enroll` با دعوت یک‌بارمصرف و پاسخ `deviceToken`) credential همان دستگاه آزمایشی را در فرایند امن نگه دارد. پاسخ را چاپ نکنید، credential را از Agent استخراج نکنید و شناسه یا توکن حدس نزنید.

در فرایند محلی آداپتور، رازها را از سازوکار امن محلی تأمین کنید:

| متغیر | مقدار |
|---|---|
| TAPIKPROBE_DEVICE_TOKEN | فقط credential دستگاه ثبت‌شدهٔ منتخب |
| TAPIKPROBE_MCP_TOKEN | راز تصادفی مستقل ۳۲ بایت base64url |
| TAPIKPROBE_PORT | 8787 |
| TAPIKPROBE_MCP_PORT | 8788 |

```text
node src/mcp-readonly.mjs
```

کلاینت آزمایشگاهی همان دستگاه: Streamable HTTP، آدرس `http://127.0.0.1:8788/mcp` و Authorization Bearer **فقط MCP token**. این نسخه فقط JSON POST و نسخه‌های 2025-06-18 و 2025-03-26 را می‌پذیرد. از مرورگری که Origin می‌فرستد یا از مدل/پروکسی ابری استفاده نکنید.

- ابتدا `initialize`، سپس `tools/list`.
- `list_devices({})`: حداکثر یک دستگاه.
- `device_status({})`: وضعیت ثبت همان دستگاه. `online:null` یعنی وضعیت آنلاین نامعلوم، نه آفلاین.
- هیچ ورودی ID، URL، اجرای shell، فایل، صفحه، مدیریت شبکه یا Modbus write ندارد. مدل مجوز صدور یا تغییر اعتبار ندارد.

اجرای Grant-aware به‌صورت مستقل و فقط از کد محلی اپراتور در [راهنمای grant](mcp-granted-lab.md) است؛ API عمومی صدور grant ندارد. به‌صورت پیش‌فرض هیچ grant صادر نشده است. صدور فقط برای دستگاه منتخب، scope مشخص، تأیید واقعی اپراتور و حداکثر ۵ دقیقه؛ توقف آداپتور، لغو grant و لغو ثبت دستگاه، دسترسی را مسدود می‌کند. مسیر ثابت قبلی این grantها را استفاده نمی‌کند.

مستندات [MCP محلی](mcp-readonly-lab.md)، [سلامت Agent](agent-health.md)، [mTLS آزمایشگاهی](tls-registry-lab.md) و [Modbus شبیه‌ساز](modbus-map-lab.md) حدود هر قابلیت را مشخص کرده‌اند. قابلیت‌های mTLS و Modbus از مسیر MCP فوق قابل فراخوانی نیستند. هیچ تجهیز واقعی/شبکه صنعتی به این آزمایش متصل نکنید.

## ۵. چک‌لیست تحویل و پذیرش (هنوز نهایی نشده)

- [ ] اجرای واقعی روی Windows PowerShell غیرمدیر، نصب تازه Node 24 معتبر، کنترل OpenSSL در صورت آزمون TLS.
- [ ] بسته با نسخه، SHA commit، SHA256، مجوز MIT و فهرست منابع دقیق؛ ساخت/امضا/صحت نصب‌کننده Windows هنوز پذیرش نشده است.
- [ ] Hub فقط loopback؛ رد آدرس خارجی، Origin، Proxy، credential نامعتبر و دسترسی خارج از scope.
- [ ] ثبت/خروج Agent، رد تکرار دعوت، چرخش و لغو credential در آزمایش واقعی Windows.
- [ ] اتصال MCP با مدل محلی واقعی، کشف ابزار، رد ابزار نامجاز، قطع دسترسی پس از لغو. مدل خارجی آزمایش نشده.
- [ ] توقف تمام فرایندها با Ctrl+C/quit؛ عدم ایجاد سرویس، Autorun، Scheduled Task یا تغییر Firewall؛ پاک کردن رازهای نشست و لغو ثبت باقی‌مانده.
- [ ] به‌روزرسانی خودکار و فایل نصب عملیاتی، شبکه خارجی، تجهیزات واقعی یا استقرار: **خارج از پذیرش این آزمایشگاه**. ابزار بررسی امضا و dry-run/update-stage، جای Installer و آزمون راه‌اندازی واقعی نیست.

## English summary

Use the exact source baseline above with stable Node 24 (minimum 22.13).
Run the local test commands, then the foreground Hub on literal IPv4
loopback only. Store a random test admin credential privately; create a
single-use invitation through the trusted local Hub API and feed it to
the foreground Agent over private stdin after explicit consent. The
Agent CLI does not export its device token. The optional fixed-token MCP
adapter uses a separately authorized selected-device credential and a
different model bearer. It exposes read-only JSON POST tools for one
device only. The grant-aware variant requires trusted in-process
operator consent, scope and expiration. No public connection, external
AI compatibility, service/autorun, unrestricted commands, industrial
write, or production/Windows installation is claimed. Use the checklist
above and stop all lab processes at the end.
