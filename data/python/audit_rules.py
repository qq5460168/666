#!/usr/bin/env python3
# -*- coding:utf-8 -*-
"""
audit_rules.py — 规则合并前的自动审计（语法错误 / 规则错误 / 死域名 / AI 严重误杀）

在 update-rules.sh 下载完上游规则、执行 merge.py 之前运行：
  - 语法错误：明显不符合 AdGuard/ABP/hosts 语法的行（全角符号、BOM、残缺规则等）
  - 规则错误：单标签域名、直接封禁公共后缀（如 ||com^、||com.cn^）等
  - 死域名  ：多解析器 DoH 交叉验证（A/AAAA 均 NXDOMAIN）的新增/轮转域名
  - AI 误杀 ：默认只检查本次新增域名，判定为「正常服务 + 高置信」的封禁规则

所有被判定有问题的原始规则行会整行追加到 data/rules/error.txt，
merge.py 会按整行精确剔除（黑名单/白名单同时生效）。
同时把本次新剔除的规则写入 data/audit/removed-YYYY-MM-DD.log，并自动清理 30 天前日志。

AI 开关：data/rules/ai_audit_switch.txt（on=启用 / off=关闭，改完保存即生效）。
活动记录：data/audit/removed-YYYY-MM-DD.log 与 tmp/audit-report.md（上传为 artifact）。
"""
import os
import re
import sys
import json
import time
import datetime
import subprocess
import urllib.request
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "../.."))
TMP_DIR = os.path.join(REPO_ROOT, "tmp")
ERROR_FILE = os.path.join(REPO_ROOT, "data", "rules", "error.txt")
REPORT_FILE = os.path.join(TMP_DIR, "audit-report.md")
SRC_INDEX = os.path.join(TMP_DIR, "src_index")
AI_SWITCH_FILE = os.path.join(REPO_ROOT, "data", "rules", "ai_audit_switch.txt")
AUDIT_DIR = os.path.join(REPO_ROOT, "data", "audit")

BEIJING_TZ = datetime.timezone(datetime.timedelta(hours=8))

MAGPIE_API_BASE = os.environ.get("MAGPIE_API_BASE", "http://magpie.916899380.xyz:34250/v1").rstrip("/")
MAGPIE_API_KEY = os.environ.get("MAGPIE_API_KEY", "").strip()
MAGPIE_MODEL = os.environ.get("MAGPIE_MODEL", "auto/qwen3.8-flash").strip()
MAGPIE_MODEL_FALLBACK = "auto/glm-5.3-flash"

AUDIT_AI = os.environ.get("AUDIT_AI", "1") != "0"
AUDIT_AI_SLICE = int(os.environ.get("AUDIT_AI_SLICE", "0") or "0")
AUDIT_AI_MAX = int(os.environ.get("AUDIT_AI_MAX", "400") or "0")
AUDIT_DEAD = os.environ.get("AUDIT_DEAD", "1") != "0"
AUDIT_DEAD_SLICE = int(os.environ.get("AUDIT_DEAD_SLICE", "1000") or "0")
AUDIT_DEAD_MAX = int(os.environ.get("AUDIT_DEAD_MAX", "2000") or "0")
AUDIT_FULL = os.environ.get("AUDIT_FULL", "0") == "1"
AUDIT_DEAD_MIN = int(os.environ.get("AUDIT_DEAD_MIN", "3") or "3")
AUDIT_DRY = os.environ.get("AUDIT_DRY", "0") == "1"
AUDIT_LOG_DAYS = int(os.environ.get("AUDIT_LOG_DAYS", "30") or "30")

# 常见公共后缀（直接封禁整条后缀属于严重规则错误）
PUBLIC_SUFFIXES = {
    "com", "net", "org", "cn", "cc", "co", "io", "me", "tv", "info", "top", "xyz",
    "vip", "club", "site", "online", "shop", "app", "dev", "cloud", "pro", "biz",
    "edu", "gov", "mil", "int", "asia", "mobi", "name", "tel", "travel", "xxx",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "com.sg", "com.my", "com.au", "com.br", "com.ru", "com.mx",
    "co.uk", "co.jp", "co.kr", "co.in", "co.nz", "co.za", "co.id", "co.th",
    "org.uk", "net.cn", "gov.uk", "ac.uk", "edu.au", "gov.au",
}

RE_HOSTS_LOCAL = re.compile(r"^(0\.0\.0\.0|127\.0\.0\.1|::1?|::)[ \t]+([^\s#]+)(?:[ \t]+#.*)?$")
RE_HOSTS_ANY = re.compile(r"^[0-9a-fA-F:.]+\s+([^\s#]+)(?:[ \t]+#.*)?$")
RE_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
RE_HOST_CHARS = re.compile(r"^[A-Za-z0-9._*\-]+$")
RE_OPTIONS_SEP = re.compile(r"[/^$|]")
RE_DOMAIN_PREFIX = re.compile(r"^[~A-Za-z0-9._\-*]+(,[~A-Za-z0-9._\-*]+)*$")
BAD_CHARS = ("\ufeff", "\u200b", "\u200c", "\u200d", "\u2060")

DOH_RESOLVERS = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query", {"accept": "application/dns-json"}),
    ("google", "https://dns.google/resolve", {}),
    ("alidns", "https://dns.alidns.com/resolve", {}),
    ("dnspod", "https://doh.pub/dns-query", {"accept": "application/dns-json"}),
    ("quad9", "https://dns.quad9.net:5053/dns-query", {"accept": "application/dns-json"}),
]


def now_str():
    return datetime.datetime.now(BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print(f"[audit.py {now_str()}] {msg}", flush=True)


def http_json(url, headers=None, timeout=10, retries=1):
    last_err = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as e:  # noqa: BLE001
            last_err = e
            if attempt < retries:
                time.sleep(1.2 * (attempt + 1))
    raise last_err


def load_src_index():
    mapping = {}
    if not os.path.exists(SRC_INDEX):
        return mapping
    with open(SRC_INDEX, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 2:
                mapping[parts[0]] = parts[1]
    return mapping


def ai_switch_on():
    """读取仓库内 AI 开关文件 data/rules/ai_audit_switch.txt（on=启用 / off=关闭）。"""
    try:
        if os.path.exists(AI_SWITCH_FILE):
            with open(AI_SWITCH_FILE, "r", encoding="utf-8-sig", errors="replace") as f:
                for line in f:
                    t = line.strip().lower()
                    if not t or t.startswith("#"):
                        continue
                    return t not in ("off", "0", "false", "no", "关", "关闭")
    except Exception:  # noqa: BLE001
        pass
    return True


def append_removed_log(new_lines, remove_lines):
    """把本次新剔除的规则写入 data/audit/removed-YYYY-MM-DD.log。"""
    try:
        os.makedirs(AUDIT_DIR, exist_ok=True)
        day = datetime.datetime.now(BEIJING_TZ).strftime("%Y-%m-%d")
        path = os.path.join(AUDIT_DIR, f"removed-{day}.log")
        is_new = not os.path.exists(path)
        with open(path, "a", encoding="utf-8") as f:
            if is_new:
                f.write(f"# 666 规则剔除日志 {day}\n")
                f.write("# 时间（北京时间）\t规则行\t原因\n")
            ts = now_str()
            for line in new_lines:
                reason = str(remove_lines.get(line, "")).replace("\t", " ").replace("\n", " ")
                f.write(f"{ts}\t{line}\t{reason}\n")
        log(f"剔除日志已写入 {path}（新增 {len(new_lines)} 条）")
    except Exception as e:  # noqa: BLE001
        log(f"写剔除日志失败: {e}")


def cleanup_old_logs():
    """删除超过保留天数（默认 30 天）的 removed-*.log。"""
    if not os.path.isdir(AUDIT_DIR):
        return
    cutoff = datetime.date.today() - datetime.timedelta(days=AUDIT_LOG_DAYS)
    removed = 0
    for name in os.listdir(AUDIT_DIR):
        m = re.match(r"^removed-(\d{4}-\d{2}-\d{2})\.log$", name)
        if not m:
            continue
        try:
            day = datetime.date.fromisoformat(m.group(1))
        except ValueError:
            continue
        if day < cutoff:
            try:
                os.remove(os.path.join(AUDIT_DIR, name))
                removed += 1
            except OSError:
                pass
    if removed:
        log(f"已清理过期剔除日志 {removed} 个（保留 {AUDIT_LOG_DAYS} 天）")


def validate_rule(s):
    """校验单行规则。

    返回: (status, host, is_allow, detail)
      status: "ok" / "syntax" / "rule_error"
      host: 提取出的主机名（可能为 None，如纯路径规则/化妆品规则）
    """
    if any(ch in s for ch in BAD_CHARS):
        return ("syntax", None, False, "包含 BOM/零宽不可见字符")

    # 化妆品规则（元素隐藏）：##、#@#、#?#、#$#
    if any(mark in s for mark in ("##", "#@#", "#?#", "#$#")):
        marks = [m for m in ("##", "#@#", "#?#", "#$#") if m in s]
        mark = min(marks, key=len) if marks else "##"
        idx, best_mark = -1, mark
        for m in ("#@#", "#?#", "#$#", "##"):
            i = s.find(m)
            if i != -1 and (idx == -1 or i < idx or (i == idx and len(m) > len(best_mark))):
                idx, best_mark = i, m
        prefix, selector = s[:idx].strip(), s[idx + len(best_mark):].strip()
        if not selector:
            return ("syntax", None, False, "化妆品规则缺少选择器")
        if prefix and not RE_DOMAIN_PREFIX.match(prefix):
            return ("syntax", None, True if s.startswith("@@") else False,
                    f"化妆品规则域名前缀非法: {prefix[:40]}")
        return ("ok", None, False, "")

    # 纯正则规则
    if s.startswith("/") and s.count("/") >= 2 and not s.startswith("//"):
        return ("ok", None, False, "")

    # hosts 规则
    m = RE_HOSTS_LOCAL.match(s)
    if m:
        host = m.group(2).strip().lower().rstrip(".")
        if not host or ".." in host or not RE_HOST_CHARS.match(host):
            return ("syntax", None, False, "hosts 行域名非法")
        if ("." not in host and not RE_IPV4.match(host)
                and host not in ("localhost", "local", "loopback", "broadcasthost")):
            return ("rule_error", host, False, "hosts 单标签域名（无有效后缀）")
        return ("ok", host, False, "")

    # 其他 IP 的 hosts 行（如 142.250.x.x mtalk.google.com）
    m = RE_HOSTS_ANY.match(s)
    if m:
        host = m.group(1).strip().lower().rstrip(".")
        return ("ok", host, False, "hosts-other-ip")

    # ABP / AdGuard 域名规则
    t = s
    is_allow = False
    if t.startswith("@@"):
        is_allow = True
        t = t[2:]
    if t.startswith("||"):
        t = t[2:]
    elif t.startswith("|"):
        t = t[1:]
    else:
        return ("syntax", None, False, "无法识别的规则语法（缺少 || / @@|| 前缀）")

    if not t:
        return ("syntax", None, is_allow, "规则主体为空")
    # 允许纯路径规则，例如 @@||/template/xxx.js$domain=a.com
    if t.startswith("/"):
        return ("ok", None, is_allow, "")

    host = RE_OPTIONS_SEP.split(t, 1)[0].strip()
    if not host:
        return ("syntax", None, is_allow, "缺少域名主体")
    if not re.match(r"^[A-Za-z0-9._*\-:]+$", host):
        return ("syntax", None, is_allow, f"主机名含非法字符: {host[:50]}")
    if ".." in host or host.startswith("."):
        return ("syntax", None, is_allow, f"主机名存在空标签: {host[:50]}")

    # 端口处理（如 ||example.com:8080^）
    hostname = host
    if ":" in host:
        hostname, port = host.rsplit(":", 1)
        if not port.isdigit():
            return ("syntax", None, is_allow, f"端口格式非法: {host[:50]}")
        if not hostname:
            return ("syntax", None, is_allow, "缺少主机名")

    hostname = hostname.lower().rstrip(".")
    if RE_IPV4.match(hostname):
        return ("ok", hostname, is_allow, "")

    if "." not in hostname:
        if "*" in hostname:
            return ("ok", hostname, is_allow, "wildcard-tld")
        return ("rule_error", hostname, is_allow, "单标签/无有效后缀域名")

    labels = hostname.split(".")
    if any(not lab for lab in labels):
        return ("syntax", None, is_allow, f"主机名存在空标签: {host[:50]}")
    last = labels[-1]
    if last == "*":
        # 顶级域通配，属于极宽规则；不直接删除，交给报告提示
        return ("ok", hostname, is_allow, "wildcard-tld")
    if not re.search(r"[a-z]", last):
        return ("syntax", None, is_allow, f"顶级域非法: {host[:50]}")
    if hostname in PUBLIC_SUFFIXES:
        return ("rule_error", hostname, is_allow, "直接封禁公共后缀（严重规则错误）")

    return ("ok", hostname, is_allow, "")


def collect_upstream():
    """扫描 tmp/rules*.txt 与 tmp/allow*.txt。

    返回:
      bad: {line: (reason, source_name)}
      block_hosts: {host: set(lines)}
      allow_hosts: set(host)
      stats: dict
    """
    src_index = load_src_index()
    names = sorted(
        [n for n in os.listdir(TMP_DIR) if re.match(r"^(rules|allow)\d+\.txt$", n)]
    )
    files = [os.path.join(TMP_DIR, n) for n in names]

    bad = {}
    block_hosts = {}
    allow_hosts = set()
    stats = {"files": len(files), "lines": 0, "ok": 0, "syntax": 0, "rule_error": 0,
             "hosts_other_ip": 0, "wildcard_tld": 0}

    for path in files:
        fname = os.path.basename(path)
        src_name = src_index.get(fname, fname)
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith(("!", "[", "#")):
                    continue
                stats["lines"] += 1
                status, host, is_allow, detail = validate_rule(s)
                if status == "syntax":
                    stats["syntax"] += 1
                    bad.setdefault(s, (f"语法错误：{detail}", src_name))
                elif status == "rule_error":
                    stats["rule_error"] += 1
                    bad.setdefault(s, (f"规则错误：{detail}", src_name))
                else:
                    stats["ok"] += 1
                    if detail == "hosts-other-ip":
                        stats["hosts_other_ip"] += 1
                    if detail == "wildcard-tld":
                        stats["wildcard_tld"] += 1
                    if host:
                        if is_allow:
                            allow_hosts.add(host)
                        else:
                            block_hosts.setdefault(host, set()).add(s)
    return bad, block_hosts, allow_hosts, stats


def extract_host(line):
    s = line.strip()
    if not s or s.startswith(("!", "[", "#", "@@")):
        return None
    m = RE_HOSTS_LOCAL.match(s) or RE_HOSTS_ANY.match(s)
    if m:
        host = m.group(m.lastindex).strip().lower().rstrip(".")
        return host
    if s.startswith("||"):
        s = s[2:]
    elif s.startswith("|"):
        s = s[1:]
    else:
        return None
    if s.startswith("/"):
        return None
    host = RE_OPTIONS_SEP.split(s, 1)[0].strip().lower().rstrip(".")
    return host or None


def load_old_domains():
    """从 git HEAD 的 rules.txt / allow.txt 读取上一版已有域名。"""
    domains = set()
    for fn in ("rules.txt", "allow.txt"):
        try:
            out = subprocess.run(
                ["git", "-C", REPO_ROOT, "show", f"HEAD:{fn}"],
                capture_output=True, timeout=30, check=False,
            )
            if out.returncode != 0:
                continue
            text = out.stdout.decode("utf-8-sig", "replace")
            for line in text.splitlines():
                host = extract_host(line)
                if host:
                    domains.add(host)
        except Exception:  # noqa: BLE001
            pass
    return domains


def is_valid_domain_for_dns(host):
    if not host:
        return False
    if "*" in host or "?" in host or " " in host:
        return False
    if RE_IPV4.match(host):
        return False
    if ":" in host:
        return False
    if "." not in host:
        return False
    return bool(re.match(r"^[a-z0-9._\-]+$", host))


# ---------------- DoH 死域名检测 ----------------

def doh_query(resolver, name, qtype):
    label, url, headers = resolver
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}name={urllib.parse.quote(name)}&type={qtype}"
    h = {"user-agent": "666-rule-audit/1.0"}
    h.update(headers)
    try:
        data = http_json(full, headers=h, timeout=6, retries=1)
    except Exception:  # noqa: BLE001
        return "ERR"
    status = data.get("Status")
    if status == 3:
        return "NX"
    if status == 0:
        return "ALIVE"
    return "ERR"


def probe_resolvers():
    """启动时探测哪些 DoH 解析器可用（example.com 应返回 ALIVE/NOERROR）。"""
    usable = []

    def check(r):
        return r, doh_query(r, "example.com", "A")

    with ThreadPoolExecutor(max_workers=len(DOH_RESOLVERS)) as ex:
        for r, st in ex.map(check, DOH_RESOLVERS):
            if st != "ERR":
                usable.append(r)
            else:
                log(f"DoH 探活失败，跳过解析器: {r[0]}")
    log(f"可用 DoH 解析器: {[r[0] for r in usable]}")
    return usable


def judge_dead_domain(host, resolvers):
    """多解析器 A+AAAA 交叉判断。返回 (is_dead, detail)"""
    nx_resolvers = 0
    definitive = 0
    for r in resolvers:
        a = doh_query(r, host, "A")
        if a == "ALIVE":
            return (False, f"{r[0]} 有解析")
        if a == "ERR":
            continue
        aaaa = doh_query(r, host, "AAAA")
        if aaaa == "ALIVE":
            return (False, f"{r[0]} 有解析(AAAA)")
        if aaaa == "ERR":
            continue
        if a == "NX" and aaaa == "NX":
            nx_resolvers += 1
            definitive += 1
        else:
            definitive += 1
    # 默认需至少 3 个解析器确认（AUDIT_DEAD_MIN 可调），避免单边 DNS 误判
    if nx_resolvers >= AUDIT_DEAD_MIN or (
            AUDIT_DEAD_MIN <= 2 and nx_resolvers >= 2 and definitive == nx_resolvers):
        return (True, f"{nx_resolvers}/{definitive} 个解析器 A+AAAA 全部 NXDOMAIN")
    return (False, f"证据不足(nx={nx_resolvers}, definitive={definitive})")


def run_dead_check(domains, resolvers):
    dead = {}
    if not domains or len(resolvers) < 2:
        return dead
    log(f"开始死域名检测: {len(domains)} 个域名 / {len(resolvers)} 个解析器")
    done = 0
    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(judge_dead_domain, d, resolvers): d for d in domains}
        for fut in as_completed(futs):
            d = futs[fut]
            done += 1
            try:
                is_dead, detail = fut.result()
            except Exception as e:  # noqa: BLE001
                is_dead, detail = False, f"err:{e}"
            if is_dead:
                dead[d] = detail
            if done % 200 == 0:
                log(f"死域名检测进度 {done}/{len(domains)}，已判定死亡 {len(dead)}")
    log(f"死域名检测完成: 死亡 {len(dead)} / {len(domains)}")
    return dead


# ---------------- AI 误杀检测 ----------------

AI_SYS = (
    "你是域名分类专家，熟悉中文互联网广告/黑灰产/赌博/色情域名命名与 CDN 基础设施。"
    "现在要审核一份广告拦截规则，找出可能被「严重误杀」的正常服务域名。"
    "对给定域名逐个判断类型，只按域名本身和常识推断，不确定就标 低。"
)
AI_TYPES = ["广告", "统计追踪", "赌博", "色情", "诈骗钓鱼", "灰产", "正常服务", "基础设施", "未知"]


def ai_ask_batch(domains, model):
    prompt = (
        "判断以下域名属于哪一类，类别只能取：" + "/".join(AI_TYPES) + "。\n"
        "注意：如果域名是正常网站、App、公共服务、运营商、软件更新、支付、云/CDN 基础服务，"
        "请标为「正常服务」或「基础设施」，只有非常确定时才用 confidence=高；"
        "如果它更像广告、追踪、统计、赌博、色情、灰产，请如实标注；不确定标「未知」+低。\n"
        "confidence 取 高/中/低；reason 用不超过 20 字中文说明依据。\n"
        "只输出 JSON 数组，不要任何解释或代码块标记，每项格式："
        '{"domain":"...","type":"...","confidence":"...","reason":"..."}\n'
        "必须覆盖全部域名，顺序一致：\n" + "\n".join(domains)
    )
    url = f"{MAGPIE_API_BASE}/chat/completions"
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": AI_SYS},
            {"role": "user", "content": prompt},
        ],
        "stream": False,
        "temperature": 0.1,
    }
    headers = {
        "Authorization": f"Bearer {MAGPIE_API_KEY}",
        "Content-Type": "application/json",
        "User-Agent": "666-rule-audit/1.0",
    }
    # 需要 POST，单独实现
    import urllib.request as _u
    raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
    for attempt in range(3):
        try:
            req = _u.Request(url, data=raw_body, headers=headers, method="POST")
            with _u.urlopen(req, timeout=150) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            break
        except Exception as e:  # noqa: BLE001
            log(f"AI 请求失败({model}) 第{attempt + 1}次: {e}")
            time.sleep(2 + attempt * 3)
            data = None
    if not data:
        return {}, None
    usage = data.get("usage") or {}
    try:
        content = data["choices"][0]["message"]["content"]
    except Exception:  # noqa: BLE001
        return {}, usage
    m = re.search(r"\[[\s\S]*\]", content or "")
    if not m:
        return {}, usage
    try:
        arr = json.loads(m.group(0))
    except Exception:  # noqa: BLE001
        return {}, usage
    res = {}
    for it in arr:
        if not isinstance(it, dict):
            continue
        d = str(it.get("domain", "")).strip().lower()
        if not d:
            continue
        res[d] = {
            "domain": d,
            "type": str(it.get("type", "未知"))[:10],
            "confidence": str(it.get("confidence", "低"))[:2],
            "reason": str(it.get("reason", ""))[:80],
        }
    return res, usage


def run_ai_check(domains):
    """返回 (misblock: {domain: record}, ai_meta: dict)"""
    misblock = {}
    meta = {"checked": 0, "requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
            "model": MAGPIE_MODEL, "errors": 0}
    if not domains:
        return misblock, meta
    if not MAGPIE_API_KEY:
        log("未设置 MAGPIE_API_KEY，跳过 AI 误杀检测")
        meta["skipped"] = True
        return misblock, meta

    batch_size = 30
    batches = [domains[i:i + batch_size] for i in range(0, len(domains), batch_size)]
    log(f"开始 AI 误杀检测: {len(domains)} 个域名 / {len(batches)} 批 / 模型 {MAGPIE_MODEL}")

    def worker(batch, model):
        res, usage = ai_ask_batch(batch, model)
        if not res and model != MAGPIE_MODEL_FALLBACK:
            res, usage = ai_ask_batch(batch, MAGPIE_MODEL_FALLBACK)
        return res, usage

    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {ex.submit(worker, b, MAGPIE_MODEL): b for b in batches}
        for fut in as_completed(futs):
            try:
                res, usage = fut.result()
            except Exception as e:  # noqa: BLE001
                log(f"AI 批次异常: {e}")
                meta["errors"] += 1
                continue
            meta["requests"] += 1
            if usage:
                meta["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
                meta["completion_tokens"] += int(usage.get("completion_tokens") or 0)
            if not res:
                meta["errors"] += 1
                continue
            meta["checked"] += len(res)
            for d, rec in res.items():
                if rec["type"] == "正常服务" and rec["confidence"] == "高":
                    misblock[d] = rec

    log(f"AI 误杀检测完成: 覆盖 {meta['checked']}/{len(domains)}，"
        f"判定严重误杀 {len(misblock)}，请求 {meta['requests']} 次，"
        f"tokens 输入 {meta['prompt_tokens']} / 输出 {meta['completion_tokens']}")
    return misblock, meta


# ---------------- 轮转抽样 ----------------

def rotation_slice(items, size, salt=""):
    n = len(items)
    if n == 0 or size <= 0:
        return []
    if size >= n:
        return list(items)
    slot = int(time.time() // 43200)  # 每 12 小时一个槽位，与工作流频率一致
    base = sum(ord(c) for c in salt)
    start = ((slot * size) + base) % n
    end = start + size
    if end <= n:
        return items[start:end]
    return items[start:] + items[:end - n]


# ---------------- 主流程 ----------------

def main():
    begin = time.time()
    if not os.path.isdir(TMP_DIR):
        log(f"未找到临时目录 {TMP_DIR}，跳过审计")
        return 0

    bad, block_hosts, allow_hosts, stats = collect_upstream()
    log(f"扫描上游文件 {stats['files']} 个，规则行 {stats['lines']}，"
        f"语法错误 {stats['syntax']}，规则错误 {stats['rule_error']}，"
        f"其他IP hosts {stats['hosts_other_ip']}，顶级域通配 {stats['wildcard_tld']}")

    # 先读取已有 error.txt：已剔除的规则行不再参与死域名/AI 检测（避免每次被当成新增域名重复检查）
    existing_err = set()
    if os.path.exists(ERROR_FILE):
        with open(ERROR_FILE, "r", encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#"):
                    existing_err.add(s)
    if existing_err:
        filtered_block = {}
        for host, lines in block_hosts.items():
            kept = {ln for ln in lines if ln not in existing_err}
            if kept:
                filtered_block[host] = kept
        block_hosts = filtered_block

    old_domains = load_old_domains()
    log(f"上一版已收录域名: {len(old_domains)}")

    all_domains = sorted(block_hosts.keys())
    new_domains = sorted(d for d in all_domains if d not in old_domains)
    log(f"本版黑名单域名 {len(all_domains)}，其中新增 {len(new_domains)}")

    # 1) 死域名检测
    dead = {}
    dead_checked = []
    if AUDIT_DEAD:
        resolvers = probe_resolvers()
        if len(resolvers) >= 2:
            dns_domains = [d for d in all_domains if is_valid_domain_for_dns(d) and d not in allow_hosts]
            new_dns = [d for d in new_domains if d in set(dns_domains)]
            if AUDIT_FULL:
                selected = dns_domains
            else:
                selected = list(new_dns)
                if AUDIT_DEAD_SLICE > 0:
                    rest = [d for d in dns_domains if d not in set(new_dns)]
                    selected += rotation_slice(rest, AUDIT_DEAD_SLICE, salt="dead")
            if AUDIT_DEAD_MAX > 0 and len(selected) > AUDIT_DEAD_MAX:
                # 优先保证新增域名全部检测，其余按序截断
                new_set = set(new_dns)
                keep = [d for d in selected if d in new_set][:AUDIT_DEAD_MAX]
                remain = AUDIT_DEAD_MAX - len(keep)
                if remain > 0:
                    keep += [d for d in selected if d not in new_set][:remain]
                selected = keep
            selected = sorted(set(selected))
            dead_checked = selected
            dead = run_dead_check(selected, resolvers)
        else:
            log("可用 DoH 解析器不足 2 个，跳过死域名检测")

    # 2) AI 误杀检测（默认只检查新增域名，避免存量轮转消耗额度过高）
    ai_enabled = AUDIT_AI and ai_switch_on()
    if AUDIT_AI and not ai_enabled:
        log("AI 开关文件为 off，跳过 AI 误杀检测")
    ai_domains = []
    if ai_enabled:
        candidates = [d for d in all_domains if "*" not in d and "?" not in d and "." in d]
        if AUDIT_FULL:
            ai_domains = candidates
        else:
            cand_new = [d for d in new_domains if d in set(candidates)]
            ai_domains = list(cand_new)
            if AUDIT_AI_SLICE > 0:
                rest = [d for d in candidates if d not in set(cand_new)]
                ai_domains += rotation_slice(rest, AUDIT_AI_SLICE, salt="ai")
        if AUDIT_AI_MAX > 0 and len(ai_domains) > AUDIT_AI_MAX:
            new_set = set(new_domains)
            keep = [d for d in ai_domains if d in new_set][:AUDIT_AI_MAX]
            remain = AUDIT_AI_MAX - len(keep)
            if remain > 0:
                keep += [d for d in ai_domains if d not in new_set][:remain]
            ai_domains = keep
        ai_domains = sorted(set(ai_domains))
    misblock, ai_meta = run_ai_check(ai_domains) if ai_enabled else ({}, {"checked": 0})

    # 3) 汇总需要剔除的原始规则行
    remove_lines = {}  # line -> reason
    for line, (reason, _src) in bad.items():
        remove_lines[line] = reason

    for host, detail in dead.items():
        for line in block_hosts.get(host, ()):
            remove_lines.setdefault(line, f"死域名：{detail}")

    for host, rec in misblock.items():
        for line in block_hosts.get(host, ()):
            remove_lines.setdefault(
                line, f"AI严重误杀：{rec['type']}（{rec['confidence']}）{rec['reason']}"
            )

    new_error_lines = []
    for line in sorted(remove_lines):
        if line not in existing_err:
            new_error_lines.append(line)

    log(f"本次需剔除规则 {len(remove_lines)} 条，其中新增写入 error.txt {len(new_error_lines)} 条")

    # 4) 写入 error.txt 与每日剔除日志
    if new_error_lines and not AUDIT_DRY:
        with open(ERROR_FILE, "a", encoding="utf-8") as f:
            # 确保文件末尾有换行
            f.write(f"\n# ===== 自动审计剔除 {now_str()} =====\n")
            for line in new_error_lines:
                f.write(line + "\n")
        log(f"已追加 {len(new_error_lines)} 条到 error.txt")
        append_removed_log(new_error_lines, remove_lines)

    if not AUDIT_DRY:
        cleanup_old_logs()

    # 5) 生成报告
    elapsed = time.time() - begin
    lines = []
    lines.append("# 666 规则自动审计报告\n")
    lines.append(f"- 生成时间（北京时间）：{now_str()}")
    lines.append(f"- 上游文件数：{stats['files']}，规则行数：{stats['lines']}")
    lines.append(f"- 语法错误：{stats['syntax']} 条")
    lines.append(f"- 规则错误：{stats['rule_error']} 条")
    lines.append(f"- 死域名检测：检查 {len(dead_checked)} 个，判定死亡 {len(dead)} 个")
    lines.append(f"- AI 误杀检测：检查 {ai_meta.get('checked', 0)} 个域名，"
                 f"请求 {ai_meta.get('requests', 0)} 次，"
                 f"tokens 输入 {ai_meta.get('prompt_tokens', 0)} / 输出 {ai_meta.get('completion_tokens', 0)}")
    lines.append(f"- AI 判定严重误杀：{len(misblock)} 个")
    lines.append(f"- 本次剔除规则总数：{len(remove_lines)}，"
                 f"新写入 error.txt：{len(new_error_lines)}")
    lines.append(f"- AI 检测开关：{'启用' if ai_enabled else '关闭'}，"
                 f"模式：{'仅新增域名' if AUDIT_AI_SLICE <= 0 and not AUDIT_FULL else '新增+存量轮转/全量'}")
    lines.append(f"- 剔除日志：data/audit/removed-YYYY-MM-DD.log（自动清理 {AUDIT_LOG_DAYS} 天前的日志）")
    lines.append(f"- 提示：非本地 IP 的 hosts 映射行 {stats['hosts_other_ip']} 条、"
                 f"顶级域通配规则 {stats['wildcard_tld']} 条（仅提示，未自动删除）")
    lines.append(f"- 总耗时：{elapsed:.1f}s\n")

    def dump_section(title, pairs, limit=30):
        lines.append(f"\n## {title}（{len(pairs)}）\n")
        if not pairs:
            lines.append("无\n")
            return
        for line, reason in pairs[:limit]:
            lines.append(f"- `{line}` — {reason}")
        if len(pairs) > limit:
            lines.append(f"- ...（其余 {len(pairs) - limit} 条见 error.txt / 工作流日志）")

    syntax_pairs = [(l, r) for l, r in remove_lines.items() if r.startswith("语法错误")]
    rule_pairs = [(l, r) for l, r in remove_lines.items() if r.startswith("规则错误")]
    dead_pairs = [(l, r) for l, r in remove_lines.items() if r.startswith("死域名")]
    ai_pairs = [(l, r) for l, r in remove_lines.items() if r.startswith("AI严重误杀")]
    dump_section("语法错误", syntax_pairs)
    dump_section("规则错误", rule_pairs)
    dump_section("死域名", dead_pairs)
    dump_section("AI 严重误杀", ai_pairs)

    report = "\n".join(lines) + "\n"
    try:
        with open(REPORT_FILE, "w", encoding="utf-8") as f:
            f.write(report)
        log(f"审计报告已写入 {REPORT_FILE}")
    except Exception as e:  # noqa: BLE001
        log(f"写报告失败: {e}")

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as f:
                f.write(report)
        except Exception:  # noqa: BLE001
            pass

    print("\n" + "=" * 60)
    print(report)
    print("=" * 60 + "\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
