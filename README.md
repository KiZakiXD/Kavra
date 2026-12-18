<div align="center">

<img src="brand/logo.svg" width="420" alt="Kavra">

**Authorized security checks, with a paper trail.**

[English](#english) · [Bahasa Indonesia](#bahasa-indonesia) · [中文](#中文)

</div>

---

## English

Kavra checks a web target you own — or have written permission to
test — and keeps receipts for everything it did. A navigator drafts
the route, an operator runs the checks inside strict guardrails, and
a verifier can re-run any finding later to stamp it confirmed or
resolved.

No database server, no build step, no third-party packages.
Python 3.11+ and SQLite are the whole stack.

### Run it

```bash
git clone https://github.com/KiZakiXD/Kavra.git
cd Kavra
python3 -m kavra serve
```

Dashboard: http://127.0.0.1:8917

Or headless:

```bash
python3 -m kavra run https://app.example.com --report
# active checks (exposure sweep), only on targets you may test:
python3 -m kavra run https://app.example.com --active --report
```

### What it checks

- DNS resolution and domain posture (SPF, DMARC, CAA, MX/NS)
- TLS protocol and certificate expiry/validity
- HTTP baseline: security headers, HSTS, cookie flags, CORS,
  version banners, directory listing, HTTPS downgrade redirects
- Surface inventory: same-host links, forms, robots.txt, mixed content
- Sensitive-path exposure (`.git/HEAD`, `.env`, backups, ...) —
  only with explicit active-check approval, and hits need a content
  signature, not just a 200
- Injection surface: SQL error leakage and unescaped reflection
  (active, approval required, detection only — no exploitation)
- Common-port reachability: Telnet, SMB, RDP, exposed databases
  (active, approval required)

### Guardrails

- Scope hosts are declared per mission; every request and redirect
  hop is checked before it leaves
- Private/reserved addresses blocked unless it's a lab mission
- Hard request budget + pacing between requests
- Findings carry evidence; the ledger records every step
- Dashboard binds to localhost; set `KAVRA_TOKEN` before exposing it

### Optional LLM summaries

Point Kavra at any OpenAI-compatible endpoint and summaries get
written by that model, from the findings list only:

```bash
KAVRA_LLM_BASE_URL=https://api.openai.com/v1 \
KAVRA_LLM_API_KEY=... KAVRA_LLM_MODEL=... \
python3 -m kavra serve
```

Without it, summaries are generated locally. The model never
decides what gets probed.

### Layout

```text
kavra/core/    scope guard, SQLite store, ledger
kavra/probes/  DNS, domain, TLS, HTTP, crawl, exposure, injection, ports
kavra/crew/    navigator, operator, verifier, summary
kavra/web/     dashboard server + static UI
kavra/report/  markdown export
tests/         pytest suite
docs/          architecture and safety model
```

### Tests

```bash
pip install pytest
python3 -m pytest -q
```

---

## Bahasa Indonesia

Kavra ngecek target web milik lu sendiri — atau yang lu punya izin
tertulis buat ngetes — dan semua langkahnya tercatat. Navigator
nyusun rutenya, operator jalanin ceknya di dalam guardrail ketat,
verifier bisa ngecek ulang temuan kapan pun buat ngasih cap
confirmed atau resolved.

Nggak perlu database server, nggak ada build step, nggak ada paket
pihak ketiga. Python 3.11+ sama SQLite doang.

### Jalanin

```bash
git clone https://github.com/KiZakiXD/Kavra.git
cd Kavra
python3 -m kavra serve
```

Dashboard: http://127.0.0.1:8917

Atau tanpa dashboard:

```bash
python3 -m kavra run https://app.example.com --report
# cek aktif (sweep exposure), cuma buat target yang boleh lu tes:
python3 -m kavra run https://app.example.com --active --report
```

### Yang dicek

- Resolusi DNS dan postur domain (SPF, DMARC, CAA, MX/NS)
- Protokol TLS dan masa berlaku/validitas sertifikat
- Baseline HTTP: security header, HSTS, flag cookie, CORS, banner
  versi, directory listing, redirect turun ke HTTP
- Inventaris permukaan: link se-host, form, robots.txt, mixed content
- Exposure file sensitif (`.git/HEAD`, `.env`, backup, ...) — cuma
  kalau ada approval cek aktif, dan hit harus cocok signature
  konten, bukan cuma status 200
- Permukaan injeksi: bocoran error SQL dan refleksi tanpa escape
  (aktif, perlu approval, deteksi doang — bukan eksploitasi)
- Port umum yang kebuka: Telnet, SMB, RDP, database terekspos
  (aktif, perlu approval)

### Guardrail

- Host scope dideklarasikan per misi; tiap request dan hop redirect
  dicek sebelum keluar
- Alamat private/reserved diblokir kecuali misi lab
- Budget request keras + jeda antar request
- Temuan bawa evidence; ledger nyatet semua langkah
- Dashboard bind ke localhost; set `KAVRA_TOKEN` sebelum diekspos

### Ringkasan LLM (opsional)

Arahkan ke endpoint OpenAI-compatible mana pun, ringkasannya ditulis
model itu dari daftar temuan doang. Tanpa itu, ringkasan dibuat
lokal. Model nggak pernah mutusin apa yang dicek.

### Struktur

```text
kavra/core/    scope guard, store SQLite, ledger
kavra/probes/  DNS, domain, TLS, HTTP, crawl, exposure, injeksi, port
kavra/crew/    navigator, operator, verifier, summary
kavra/web/     server dashboard + UI statis
kavra/report/  ekspor markdown
tests/         suite pytest
docs/          arsitektur dan model keamanan
```

### Test

```bash
pip install pytest
python3 -m pytest -q
```

---

## 中文

Kavra 检查你自己拥有、或已获得书面授权测试的网站目标，并把每一步
都记录下来。navigator 规划检查路线，operator 在严格的护栏内执行
检查，verifier 可以随时复测任何发现，标记为 confirmed 或 resolved。

不需要数据库服务器，没有构建步骤，没有第三方包。
Python 3.11+ 加 SQLite 就是全部。

### 运行

```bash
git clone https://github.com/KiZakiXD/Kavra.git
cd Kavra
python3 -m kavra serve
```

控制台：http://127.0.0.1:8917

也可以不用控制台：

```bash
python3 -m kavra run https://app.example.com --report
# 主动检查（敏感路径扫描），只用于你有权测试的目标：
python3 -m kavra run https://app.example.com --active --report
```

### 检查内容

- DNS 解析与域名状态（SPF、DMARC、CAA、MX/NS）
- TLS 协议与证书有效期/有效性
- HTTP 基线：安全响应头、HSTS、Cookie 标志、CORS、版本横幅、
  目录列表、HTTPS 降级重定向
- 表面清单：同主机链接、表单、robots.txt、混合内容
- 敏感路径暴露（`.git/HEAD`、`.env`、备份文件等）——需要明确的
  主动检查批准，且命中必须匹配内容签名，不能只看 200
- 注入面：SQL 错误泄漏与未转义反射（主动检查，需批准，仅检测）
- 常见端口可达性：Telnet、SMB、RDP、暴露的数据库（主动检查，需批准）

### 护栏

- 每个任务声明范围主机；每个请求和重定向都先检查再发出
- 私有/保留地址默认拦截，实验室任务除外
- 硬性请求预算 + 请求间隔
- 发现附带证据；ledger 记录每一步
- 控制台默认绑定 localhost；对外暴露前先设置 `KAVRA_TOKEN`

### 可选的 LLM 摘要

指向任意 OpenAI 兼容接口，摘要由模型根据发现列表撰写。
不配置时摘要在本地生成。模型从不决定检查什么。

### 结构

```text
kavra/core/    范围护栏、SQLite 存储、ledger
kavra/probes/  DNS、域名、TLS、HTTP、爬取、暴露、注入、端口
kavra/crew/    navigator、operator、verifier、summary
kavra/web/     控制台服务器 + 静态 UI
kavra/report/  markdown 导出
tests/         pytest 测试
docs/          架构与安全模型
```

### 测试

```bash
pip install pytest
python3 -m pytest -q
```

---

## License / Lisensi / 许可证

MIT. Only test targets you own or have written permission to test.

---

**Maintained by [@kizakixd](https://github.com/KiZakiXD)**

[GitHub](https://github.com/KiZakiXD) ·
[Instagram](https://instagram.com/iamkizakixd) ·
[Telegram](https://t.me/kizakixd)
