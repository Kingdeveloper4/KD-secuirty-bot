# KD Security Bot — Cloudflare Python Worker

نسخه‌ی سازگارشده‌ی ربات تلگرام King Scanner برای Cloudflare Python Workers.

## قابلیت‌های نسخه‌ی اولیه

- دریافت دستور `/start`
- دریافت لینک HTTP/HTTPS و ارسال آن به VirusTotal
- دریافت فایل تا سقف ۲۰ مگابایت
- محاسبه SHA-256 فایل و بررسی گزارش قبلی
- نمایش آمار VirusTotal در صورت وجود گزارش قبلی
- استفاده از webhook تلگرام
- عدم ذخیره‌ی دائمی فایل روی دیسک

> نکته: اگر VirusTotal برای یک فایل یا لینک جدید تحلیل را تازه شروع کند، ربات لینک گزارش را می‌فرستد؛ در این نسخه منتظر تکمیل تحلیل نمی‌ماند. نسخه‌ی بعدی می‌تواند با Cloudflare Queues/Workflows نتیجه را به‌صورت خودکار پیگیری کند.

## Secrets موردنیاز

در Cloudflare Worker → Settings → Variables and Secrets این سه مقدار را به‌صورت Secret تعریف کن:

- `BOT_TOKEN`: توکن ربات از BotFather
- `VT_API_KEY`: کلید API از VirusTotal
- `TELEGRAM_WEBHOOK_SECRET`: یک رشته‌ی تصادفی بلند (اختیاری ولی توصیه‌شده)

هیچ‌کدام را داخل GitHub یا فایل کد قرار نده.

## Webhook

بعد از Deploy، آدرس Worker را فرضاً این‌طور در نظر بگیر:

`https://kd-security-bot.<your-subdomain>.workers.dev`

تنظیم webhook (با جایگزین‌کردن مقادیر واقعی):

```bash
curl -X POST "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook" \
  -d "url=https://kd-security-bot.<your-subdomain>.workers.dev/webhook" \
  -d "secret_token=<TELEGRAM_WEBHOOK_SECRET>"
```

اگر `TELEGRAM_WEBHOOK_SECRET` تنظیم نکردی، پارامتر `secret_token` را هم حذف کن.

بررسی سلامت:

`https://kd-security-bot.<your-subdomain>.workers.dev/health`

## توسعه محلی

نیازمند `uv` و Node.js:

```bash
uv sync
uv run pywrangler dev
```

## انتشار

```bash
uv run pywrangler deploy
```

## محدودیت‌ها و ملاحظات

- سقف فایل در این نسخه ۲۰ مگابایت است و ممکن است محدودیت‌های Telegram/VirusTotal/Cloudflare نیز اعمال شوند.
- برای فایل‌های جدید، نتیجه‌ی تحلیل به‌صورت لینک گزارش فرستاده می‌شود؛ پیگیری خودکار نتیجه هنوز پیاده‌سازی نشده است.
- ارسال فایل به VirusTotal به معنی اشتراک‌گذاری فایل با سرویس VirusTotal و مطابق سیاست‌های آن است. فایل‌های خصوصی یا محرمانه را ارسال نکن.
