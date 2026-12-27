<div align="center">

# 🌐 زیرساخت جامع سرورهای ایران ⟷ خارج (`iran-kharej-infra`)

**پکیج کامل، حرفه‌ای و یک‌خطی (مشابه 3X-UI) برای مدیریت تانل ضدفیلتر، پنل Game-DNS، روتر هوشمند جمینای/آنتی‌گرویتی و بهینه‌سازی سرور**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![OS: Ubuntu / Debian](https://img.shields.io/badge/OS-Ubuntu%2020.04%2B%20%7C%20Debian%2011%2B-orange.svg)](#پیش‌نیازها)
[![Backhaul](https://img.shields.io/badge/Backhaul-v0.7.2%20(wssmux%20%2F%20wss)-brightgreen.svg)](#ماژول-۱-تانل-backhaul-v072--اوتباند-پرسرعت-v2ray)
[![CLI](https://img.shields.io/badge/CLI-infra%20command-purple.svg)](#نصب-یک‌خطی-مشابه-x-ui)

[🇬🇧 English Documentation (README.md)](./README.md)

</div>

---

## 🚀 نصب یک‌خطی (مشابه X-UI)

فقط کافی است این دستور یک‌خطی را روی هر سرور (ایران ۱، ایران ۲ یا خارج) اجرا کنید تا کل پروژه در `/opt/iran-kharej-infra` نصب شده و دستور سراسری **`infra`** در ترمینال فعال شود:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/rdmhr/iran-kharej-infra/main/install.sh)
```

پس از نصب، هر زمان در ترمینال عبارت **`infra`** را تایپ کنید، منوی کامل مدیریت باز می‌شود:

| دستور | عملکرد |
| :--- | :--- |
| `infra` | باز کردن منوی تعاملی مدیریت تمام ماژول‌ها |
| `infra status` | نمایش وضعیت زنده تمام سرویس‌های نصب‌شده |
| `infra update` | آپدیت خودکار پروژه به آخرین نسخه از گیت‌هاب |
| `infra uninstall` | حذف تمیز هر ماژول یا کل ابزار |

> [!IMPORTANT]
> **امنیت کامل:** هیچ آی‌پی واقعی، پسورد، کلید API یا لینک اشتراکی در کدها وجود ندارد. تمام مقادیر حساس به‌صورت تعاملی یا از فایل `.env` خوانده می‌شوند.

---

## 📋 پیش‌نیازها
- **سیستم‌عامل:** Ubuntu 20.04 / 22.04 / 24.04 یا Debian 11 / 12 (معماری `amd64` یا `arm64`)
- **رم:** حداقل ۱ گیگابایت (بهینه‌ساز خودکار Swap و بافرهای ایمن ۱ گیگابایتی دارد)
- **دسترسی:** کاربر `root`

---

## 🛠️ راهنمای قدم‌به‌قدم ماژول‌ها

### گام ۰: بهینه‌سازی کرنل و رم روی تمام سرورها (`optimize/tune-server.sh`)
در منوی `infra` گزینه **5** را بزنید:
- فعال‌سازی `BBR + fq`
- افزایش `nf_conntrack_max` به `131072` (رم ۱ گیگ) یا `262144` (رم ۲ گیگ+) و کاهش تایم‌اوت‌های `TIME_WAIT=15`، `CLOSE_WAIT=15`، `ESTABLISHED=1800`
- تنظیم بافرهای TCP ایمن برای سرورهای ۱ گیگ رم برای جلوگیری از OOM
- ساخت خودکار `1GB /swapfile` با `vm.swappiness=10`
- محدود کردن `systemd-journald` به `20M` رم و `40M` دیسک
- بررسی و غیرفعال‌سازی سرویس‌های بلااستفاده پرمصرف (مثل `warp-svc` رجیسترنشده یا `docker` بدون کانتینر).

---

### ماژول ۱: تانل Backhaul v0.7.2 + اوتباند پرسرعت V2Ray

#### پروفایل A — مخصوص SSH و کاربران پرتعداد (`2000+` اتصال هم‌زمان)
- **ترنسپورت:** `wssmux` با `16` کانال TLS/SMUX v2 از پیش بازشده و گواهی ECDSA (`prime256v1`) خودکار (جلوگیری از خطای `TLS handshake error: EOF` در ساعات پیک).
- **روی سرور ایران:** `infra` -> گزینه `1` -> گزینه `1` (`Iran Server - Profile A`). پورت تانل (پیش‌فرض `2087`) در `iptables` مخفی شده و فقط برای آی‌پی سرور خارج باز می‌شود.
- **روی سرور خارج:** `infra` -> گزینه `1` -> گزینه `2` (`Foreign Client - Profile A`). پشتیبانی کامل از **سرور چندآی‌پی (Multi-IP Source Routing)** با افزودن خودکار `ip route replace <IRAN_IP>/32 via <GATEWAY> dev <IFACE> onlink src <FOREIGN_SRC_IP>` در `ExecStartPre`.

#### پروفایل B — مخصوص V2Ray / X-UI (حذف افت سرعت دابل‌ماکس و باز کردن سریع ویدیوهای اینستاگرام)
1. **روی سرور خارج:** `infra` -> گزینه `2` (`setup-xray-outbound.sh`) برای راه‌اندازی سرویس سبک `xray-fast-8443.service` فقط روی `127.0.0.1:8443` (`VLESS`, `security: none`, `tcpNoDelay: true`, `domainStrategy: UseIPv4`).
2. **روی ایران و خارج:** تانل پروفایل B (`wss` بدون SMUX) را با `infra` -> گزینه `1` -> گزینه‌های `3` و `4` نصب کنید.
3. **در پنل X-UI ایران:** اینباند `VLESS + XTLS-Vision + REALITY` (با SNI داخلی TLS 1.3 مثل `www.aparat.com:443` و `minClient: "1.8.0"`) را طبق خروجی اسکریپت به اوتباند `127.0.0.1:8443` روت کنید.

---

### ماژول ۲: پنل اختصاصی Game-DNS (تک‌کاربره قفل‌شده روی آی‌پی + Peer-Sync)

1. **سرور ایران ۱ (Primary):** `infra` -> گزینه `3` -> گزینه `1`.
   - پنل وب و REST API روی پورت `8090` (`game-dns-panel.service`) با دیتابیس SQLite و هدر `X-API-Key`.
   - صفحه `/sub/<token>` برای ثبت خودکار آی‌پی عمومی کاربر در `ipset game_dns_allow` (همه دستگاه‌های روی یک وای‌فای هم‌زمان وصل می‌شوند، ولی اشتراک روی دو اینترنت مختلف ممکن نیست).
   - سرویس DNS اختصاصی (`custom-dns.service` پورت `53`) + اوتباند DNS روی `127.0.0.1:5353`.
2. **سرور ایران ۲ (Secondary + SNI Proxy):** `infra` -> گزینه `3` -> گزینه `2`.
   - سرویس همگام‌سازی آنی `game-dns-peer-sync.service` روی پورت `8091` (قفل‌شده در فایروال فقط برای آی‌پی سرور ایران ۱).
   - سرویس `custom-game-sniproxy.service` روی پورت‌های `80, 443, 42127, 42230` (فقط برای آی‌پی‌های داخل `game_dns_allow`).

#### نمونه فراخوانی REST API (اتصال به ربات تلگرام):
```bash
# لیست کاربران
curl -H "X-API-Key: <API_KEY>" http://<IRAN_SERVER_IP>:8090/api/users

# ساخت کاربر ۳۰ روزه تک‌آی‌پی
curl -X POST http://<IRAN_SERVER_IP>:8090/api/users/create \
  -H "X-API-Key: <API_KEY>" -H "Content-Type: application/json" \
  -d '{"username":"gamer01","days":30,"max_ips":1}'

# تمدید ۳۰ روزه
curl -X POST http://<IRAN_SERVER_IP>:8090/api/users/gamer01/renew \
  -H "X-API-Key: <API_KEY>" -H "Content-Type: application/json" \
  -d '{"days":30}'

# حذف کاربر
curl -X DELETE -H "X-API-Key: <API_KEY>" http://<IRAN_SERVER_IP>:8090/api/users/gamer01
```

---

### ماژول ۳: روتر هوشمند جمینای و آنتی‌گرویتی (`gemini-sub-router`)

روی **سرور خارج** در منوی `infra` گزینه `4` را انتخاب کنید:
- لینک اشتراک (`<SUBSCRIPTION_URL>`) را دیکود کرده، نودهای دیتاسنترهای بلاک‌شده توسط گوگل مثل **Hetzner (`AS24940`)** را خودکار رد می‌کند و فقط نودهایی را انتخاب می‌کند که روی `https://gemini.google.com/app` پاسخ واقعی **`HTTP 200`** بدهند.
- **حالت Sticky Mode:** تا زمانی که نود فعال سالم است روی همان نود می‌ماند و فقط هنگام خطا یا بلاک، خودکار سوییچ می‌کند.
- ۸۹ دامنه موجود در `gemini-router/domains.txt` (وب و اپ Gemini، دسکتاپ Antigravity، Code Assist و OAuth گوگل) به‌صورت دوره‌ای در `ipset` آپدیت شده و از طریق زنجیره ضدلوپ `GEMINI_SUB_ROUTE` (مستثنی با `--uid-owner gemini-proxy`) به `gemini-sub-proxy` هدایت می‌شوند.

---

## ✅ دستورهای تست و اعتبارسنجی (Verification)

### ۱. تست هندشیک SSH روی تانل Backhaul (`wssmux`)
```bash
timeout 5 bash -c '</dev/tcp/<IRAN_SERVER_IP>/22222' && echo "TCP OK"
ssh -vvv -o ConnectTimeout=5 -p 22222 <TEST_USER>@<IRAN_SERVER_IP> exit
journalctl -u backhaul-ssh-server -n 30 --no-pager
journalctl -u backhaul-ssh-client -n 30 --no-pager
```

### ۲. تست سرعت دانلود ۱۰ مگابایتی (بررسی نبود افت سرعت / دابل‌ماکس)
```bash
curl -x socks5h://127.0.0.1:10808 -o /dev/null -s \
  -w "HTTP: %{http_code} | TTFB: %{time_starttransfer}s | Total: %{time_total}s | Speed: %{speed_download} B/s\n" \
  https://speed.cloudflare.com/__down?bytes=10485760
```

### ۳. تست `dig` روی Game-DNS (پس از باز کردن لینک `/sub/<token>`)
```bash
# دامنه‌های بازی باید آی‌پی SNI Proxy (سرور ایران ۲) را برگردانند:
dig @<IRAN_SERVER_IP> ea.com A +short
dig @<IRAN_SERVER_2_IP> xboxlive.com A +short

# دامنه‌های عادی باید از طریق تانل خارج ریزالو شوند:
dig @<IRAN_SERVER_IP> google.com A +short

# بررسی لیست آی‌پی‌های مجاز روی هر دو سرور:
ipset list game_dns_allow
```

### ۴. تست `HTTP 200` روی `gemini.google.com/app` و لاگ روتر جمینای (سرور خارج)
```bash
curl -s -o /dev/null -w "HTTP %{http_code} -> %{url_effective}\n" -L https://gemini.google.com/app
curl --socks5-hostname 127.0.0.1:12347 -s https://ipinfo.io/json
tail -n 30 /var/log/gemini-sub-router.log
```

### ۵. بررسی قوانین `iptables`، `ipset` و بهینه‌سازی کرنل
```bash
iptables -L INPUT -n -v --line-numbers
iptables -L GAME_DNS_ACL -n -v
iptables -t nat -L GEMINI_SUB_ROUTE -n -v
ipset list gemini_domains_v4 | head -n 20
sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.netfilter.nf_conntrack_max
cat /proc/sys/net/netfilter/nf_conntrack_count
```

---

## 🔧 رفع اشکال سریع (Troubleshooting)
- **خطای `TLS handshake error: EOF` در ساعات پیک:** برای SSH حتماً از پروفایل A (`wssmux`) استفاده کرده و `optimize/tune-server.sh` را روی هر دو سرور اجرا کنید.
- **اشغال بودن پورت `53`:** در صورت وجود `dnsmasq` یا `named` روی پورت ۵۳، با `ss -tulnp | grep :53` آن را بررسی و متوقف کنید.
- **عدم اتصال کاربر Game-DNS:** کاربر باید بدون VPN لینک `/sub/<token>` را باز کند تا آی‌پی او در `ipset list game_dns_allow` روی هر دو سرور ثبت شود.
- **بلاک شدن جمینای روی سرور خارج:** لاگ `/var/log/gemini-sub-router.log` را چک کنید؛ واچ‌داگ ظرف ۹۰ ثانیه خودکار به نود سالم بعدی سوییچ می‌کند.
