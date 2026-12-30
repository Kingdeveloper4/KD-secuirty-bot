import base64
import hashlib
import json
import re
from urllib.parse import urlencode

from js import fetch, Object, Uint8Array
from pyodide.ffi import to_js
from workers import WorkerEntrypoint, Response


TELEGRAM_API = "https://api.telegram.org"
VT_API = "https://www.virustotal.com/api/v3"
MAX_FILE_SIZE = 20 * 1024 * 1024


async def http_request(url, method="GET", headers=None, body=None):
    options = {"method": method}
    if headers:
        options["headers"] = headers
    if body is not None:
        options["body"] = body

    response = await fetch(url, to_js(options, dict_converter=Object.fromEntries))
    text = await response.text()
    try:
        data = json.loads(text) if text else {}
    except Exception:
        data = {"raw": text[:1000]}
    return response.status, data, response


async def telegram_call(token, method, payload=None):
    url = f"{TELEGRAM_API}/bot{token}/{method}"
    headers = {"Content-Type": "application/json"}
    body = json.dumps(payload or {})
    status, data, _ = await http_request(
        url, method="POST", headers=headers, body=body
    )
    if status >= 400 or not data.get("ok"):
        raise RuntimeError(f"Telegram API error ({status}): {data}")
    return data.get("result")


async def send_message(token, chat_id, text):
    return await telegram_call(
        token,
        "sendMessage",
        {"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
    )


def format_result(stats, title=""):
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    if malicious:
        verdict = "🔴 مخرب"
    elif suspicious:
        verdict = "🟠 مشکوک"
    else:
        verdict = "🟢 مورد مخربی شناسایی نشد"

    prefix = f"نتیجه بررسی: {title}\n" if title else ""
    return (
        f"{prefix}{verdict}\n\n"
        f"مخرب: {malicious}\n"
        f"مشکوک: {suspicious}\n"
        f"سالم: {harmless}\n"
        f"شناسایی‌نشده: {undetected}\n\n"
        "منبع: VirusTotal"
    )


def has_results(stats):
    # گزارشی که همه‌ی شمارنده‌هایش صفر است هنوز تحلیل نشده؛ «سالم» نیست
    keys = ("malicious", "suspicious", "harmless", "undetected")
    return bool(stats) and any(stats.get(k) for k in keys)


def is_http_url(value):
    return bool(re.match(r"^https?://", value.strip(), re.IGNORECASE))


async def vt_request(api_key, endpoint, method="GET", body=None, headers=None):
    request_headers = {"x-apikey": api_key}
    if headers:
        request_headers.update(headers)
    return await http_request(
        f"{VT_API}{endpoint}",
        method=method,
        headers=request_headers,
        body=body,
    )


async def scan_url(api_key, url):
    # خروجی: (متن پیام، کار پیگیری یا None)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    status, data, _ = await vt_request(api_key, f"/urls/{url_id}")

    if status == 200:
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        if has_results(stats):
            return format_result(stats, "لینک"), None

    form = urlencode({"url": url})
    status, data, _ = await vt_request(
        api_key,
        "/urls",
        method="POST",
        body=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if status not in (200, 201):
        raise RuntimeError(f"VirusTotal URL submit failed ({status})")

    analysis_id = data.get("data", {}).get("id")
    if not analysis_id:
        raise RuntimeError("VirusTotal شناسه تحلیل را برنگرداند.")

    return (
        "🔄 لینک برای بررسی به VirusTotal ارسال شد.\n"
        "نتیجه هنوز آماده نیست؛ چند لحظه بعد گزارش را بررسی کن:\n"
        f"https://www.virustotal.com/gui/url/{url_id}"
    ), {"analysis_id": analysis_id, "title": "لینک"}


async def scan_file(api_key, token, document):
    file_size = int(document.get("file_size") or 0)
    file_name = document.get("file_name") or "uploaded_file"

    if file_size > MAX_FILE_SIZE:
        return "حجم فایل بیشتر از محدودیت ۲۰ مگابایت است.", None

    file_info = await telegram_call(token, "getFile", {"file_id": document["file_id"]})
    file_path = file_info.get("file_path")
    if not file_path:
        raise RuntimeError("مسیر دریافت فایل از تلگرام پیدا نشد.")

    download_url = f"{TELEGRAM_API}/file/bot{token}/{file_path}"
    response = await fetch(download_url)
    if response.status != 200:
        raise RuntimeError(f"دریافت فایل از تلگرام ناموفق بود ({response.status}).")

    buffer = await response.arrayBuffer()
    content = bytes(Uint8Array.new(buffer).to_py())
    if len(content) > MAX_FILE_SIZE:
        return "حجم فایل بیشتر از محدودیت ۲۰ مگابایت است.", None

    file_hash = hashlib.sha256(content).hexdigest()

    status, report, _ = await vt_request(api_key, f"/files/{file_hash}")
    if status == 200:
        stats = report.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        if has_results(stats):
            return format_result(stats, file_name), None

    boundary = "----KDScannerBoundary7MA4YWxkTrZu0gW"
    safe_name = file_name.replace('"', "").replace("\r", "").replace("\n", "")
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    multipart = head + content + tail

    status, data, _ = await vt_request(
        api_key,
        "/files",
        method="POST",
        body=Uint8Array.new(to_js(multipart)),
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    if status not in (200, 201):
        raise RuntimeError(f"ارسال فایل به VirusTotal ناموفق بود ({status}).")

    analysis_id = data.get("data", {}).get("id")
    return (
        f"🔄 فایل «{file_name}» برای بررسی به VirusTotal ارسال شد.\n"
        "نتیجه هنوز آماده نیست. پس از تکمیل تحلیل، گزارش فایل در این لینک قابل مشاهده است:\n"
        f"https://www.virustotal.com/gui/file/{file_hash}"
    ), {"analysis_id": analysis_id, "title": file_name}


def js_options(value):
    return to_js(value, dict_converter=Object.fromEntries)


async def check_analysis(env, job):
    status, data, _ = await vt_request(env.VT_API_KEY, f"/analyses/{job['analysis_id']}")
    attrs = data.get("data", {}).get("attributes", {})
    if status != 200 or attrs.get("status") != "completed":
        return False
    text = format_result(attrs.get("stats", {}), job["title"])
    if not has_results(attrs.get("stats")):
        text = "تحلیل کامل شد ولی هیچ موتوری نتیجه‌ای برنگرداند."
    await send_message(env.BOT_TOKEN, job["chat_id"], text)
    return True


async def process_update(env, update):
    token = env.BOT_TOKEN
    api_key = env.VT_API_KEY

    message = update.get("message") or update.get("edited_message")
    if not message:
        return

    chat_id = message.get("chat", {}).get("id")
    if not chat_id:
        return

    text = (message.get("text") or "").strip()
    document = message.get("document")

    if text.startswith("/start"):
        await send_message(
            token,
            chat_id,
            "سلام! به کینگ اسکنر خوش اومدی 👑\n"
            "یک لینک یا فایل (حداکثر ۲۰ مگابایت) بفرست تا با VirusTotal بررسی کنم.",
        )
        return

    await send_message(token, chat_id, "⏳ درخواستت دریافت شد؛ در حال بررسی...")

    try:
        job = None
        if document:
            result, job = await scan_file(api_key, token, document)
        elif is_http_url(text):
            result, job = await scan_url(api_key, text)
        else:
            result = "لطفاً یک لینک معتبر با http:// یا https:// یا یک فایل ارسال کن."

        await send_message(token, chat_id, result)
        if job and job["analysis_id"]:
            job["chat_id"] = chat_id
            await env.SCAN_QUEUE.send(json.dumps(job), js_options({"delaySeconds": 30}))
    except Exception as exc:
        # جزئیات فنی فقط در لاگ Cloudflare؛ پیام امن و کوتاه برای کاربر
        print(f"Processing error: {type(exc).__name__}: {exc}")
        await send_message(
            token,
            chat_id,
            "هنگام بررسی درخواست خطایی رخ داد. لطفاً کمی بعد دوباره تلاش کن.",
        )


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        url = request.url
        method = request.method

        if method == "GET" and url.endswith("/setup"):
            # وبهوک را روی همین Worker تنظیم می‌کند؛ تکرار آن بی‌خطر است
            try:
                await telegram_call(self.env.BOT_TOKEN, "setWebhook", {
                    "url": url[: -len("/setup")] + "/webhook",
                    "secret_token": self.env.TELEGRAM_WEBHOOK_SECRET,
                })
            except Exception as exc:
                print(f"Setup error: {type(exc).__name__}")
                return Response("Setup failed. Check BOT_TOKEN.", status=500)
            return Response("Webhook is set.", status=200)

        if method == "GET" and url.endswith("/health"):
            return Response("KD Security Bot is running.", status=200)

        if method != "POST" or not url.split("?")[0].endswith("/webhook"):
            return Response("Not found", status=404)

        token = getattr(self.env, "BOT_TOKEN", None)
        api_key = getattr(self.env, "VT_API_KEY", None)
        expected_secret = getattr(self.env, "TELEGRAM_WEBHOOK_SECRET", None)
        if not token or not api_key or not expected_secret:
            return Response("Worker secrets are not configured.", status=500)

        supplied_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token")
        if supplied_secret != expected_secret:
            return Response("Unauthorized", status=401)

        try:
            update = await request.json()
            # پردازش در همان درخواست webhook انجام می‌شود؛ برای کارهای طولانی
            # نسخه بعدی را با Queues/Workflows جدا می‌کنیم.
            await process_update(self.env, update)
            return Response("OK", status=200)
        except Exception as exc:
            print(f"Webhook error: {type(exc).__name__}: {exc}")
            return Response("Bad request", status=400)

   async def queue(self, batch, *args):        
    for message in batch.messages:
            try:
                done = await check_analysis(self.env, json.loads(message.body))
            except Exception as exc:
                print(f"Queue error: {type(exc).__name__}")
                done = False
            if done:
                message.ack()
            else:
                message.retry(js_options({"delaySeconds": 60}))
