import secrets, json, urllib.request, urllib.error, uuid, os

# Cloudflare API Token 必须从环境变量读取，绝不能硬编码进仓库。
# 若 token 已泄露，请立即到 Cloudflare 后台吊销并轮换：
#   export CF_API_TOKEN="cfat_xxx"
TOKEN = os.environ.get("CF_API_TOKEN")
if not TOKEN:
    raise SystemExit("缺少环境变量 CF_API_TOKEN，请先 `export CF_API_TOKEN=cfat_xxx` 再运行 deploy.py")
# 同一账户 / 同一 zone（非密钥，可公开）
ACCOUNT_ID = "900fead28cec71d4539e7627e6c30c3d"
ZONE_ID = "ba7ec2ef5e25f97626311f750b7d9ddb"
SCRIPT_NAME = "blog-encrypt"
BASE = os.path.dirname(os.path.abspath(__file__))


def read_secret(name, path, n=32):
    # CI/CD 优先用环境变量（GitHub Secrets），避免每次重新随机生成导致线上 session 失效
    env = os.environ.get(name)
    if env:
        return env
    if os.path.exists(path):
        with open(path) as f:
            return f.read().strip()
    v = secrets.token_urlsafe(n)
    with open(path, "w") as f:
        f.write(v)
    return v


# WORKER_SECRET（session 加密密钥）与 ADMIN_API_TOKEN（author CLI 用）
# 本地开发：从 .worker_secret / .admin_token 读取（已 gitignore）；CI：从同名环境变量读取
WORKER_SECRET = read_secret("WORKER_SECRET", os.path.join(BASE, ".worker_secret"))
ADMIN_API_TOKEN = read_secret("ADMIN_API_TOKEN", os.path.join(BASE, ".admin_token"))

H = {"Authorization": "Bearer %s" % TOKEN}


def api(method, path, body=None, headers_extra=None, raw=None):
    url = "https://api.cloudflare.com/client/v4" + path
    headers = dict(H)
    if headers_extra:
        headers.update(headers_extra)
    data = None
    if raw is not None:
        data = raw
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"__error__": e.read().decode("utf-8", "replace")}


def ok(res):
    return isinstance(res, dict) and res.get("success") is True


# 1. KV namespace（找已有或新建）
st, res = api("GET", "/accounts/%s/storage/kv/namespaces" % ACCOUNT_ID)
ns_id = None
if ok(res):
    for ns in res.get("result", []):
        if ns.get("title") == SCRIPT_NAME:
            ns_id = ns["id"]
            break
if not ns_id:
    st, res = api("POST", "/accounts/%s/storage/kv/namespaces" % ACCOUNT_ID, {"title": SCRIPT_NAME})
    print("CREATE KV", st, ok(res))
    if ok(res):
        ns_id = res["result"]["id"]
print("KV namespace id =", ns_id)
if not ns_id:
    raise SystemExit("KV namespace 创建失败，终止部署")

# 2. 上传 Worker（ES module 格式）
with open(os.path.join(BASE, "index.js"), encoding="utf-8") as f:
    code = f.read()

# 退出 DEV 模式：部署时传入 GH_CLIENT_ID / GH_CLIENT_SECRET 环境变量即可翻生产
GH_CLIENT_ID = os.environ.get("GH_CLIENT_ID", "")
GH_CLIENT_SECRET = os.environ.get("GH_CLIENT_SECRET", "")

bindings = [
    {"type": "kv_namespace", "name": "BLOG_KV", "namespace_id": ns_id},
    {"type": "plain_text", "name": "AUTH_GITHUB_CLIENT_ID", "text": GH_CLIENT_ID},   # 空 = DEV 模式
    {"type": "plain_text", "name": "ADMIN_IDS", "text": "t1mmoc"},
    {"type": "plain_text", "name": "CONTENT_ORIGIN", "text": "https://t1mmoc.github.io"},
    {"type": "secret_text", "name": "WORKER_SECRET", "text": WORKER_SECRET},
    {"type": "secret_text", "name": "ADMIN_API_TOKEN", "text": ADMIN_API_TOKEN},
]
if GH_CLIENT_SECRET:
    # 仅当提供 secret 才加该绑定；不提供时绑定不存在 → dev = true
    bindings.append({"type": "secret_text", "name": "AUTH_GITHUB_CLIENT_SECRET", "text": GH_CLIENT_SECRET})
meta = json.dumps({"body_part": "index.js", "compatibility_date": "2024-09-23", "bindings": bindings}).encode("utf-8")

boundary = "----bldr%s" % uuid.uuid4().hex
parts = []
parts.append(b"--" + boundary.encode() + b"\r\n")
parts.append(b'Content-Disposition: form-data; name="metadata"\r\n')
parts.append(b"Content-Type: application/json\r\n\r\n")
parts.append(meta + b"\r\n")
parts.append(b"--" + boundary.encode() + b"\r\n")
parts.append(b'Content-Disposition: form-data; name="index.js"; filename="index.js"\r\n')
parts.append(b"Content-Type: application/javascript\r\n\r\n")
parts.append(code.encode("utf-8") + b"\r\n")
parts.append(b"--" + boundary.encode() + b"--\r\n")
payload = b"".join(parts)
mp_headers = {"Content-Type": "multipart/form-data; boundary=%s" % boundary}

st, res = api("PUT", "/accounts/%s/workers/scripts/%s" % (ACCOUNT_ID, SCRIPT_NAME), raw=payload, headers_extra=mp_headers)
print("DEPLOY worker", st, ok(res))
print(json.dumps(res, ensure_ascii=False)[:800])

# 3. Route
st, res = api("POST", "/zones/%s/workers/routes" % ZONE_ID, {"pattern": "blog.tmoc.qzz.io/*", "script_name": SCRIPT_NAME})
print("ROUTE", st, ok(res) or st == 409)

# 4. DNS 子域（必须用独立 proxied A 记录，不能 CNAME 到 zone 自身 apex，
#    否则 CF 扁平化后把请求当 apex 处理，worker 路由 pattern 不触发 → 522）
st, res = api("POST", "/zones/%s/dns_records" % ZONE_ID,
              {"type": "A", "name": "blog", "content": "192.0.2.1", "proxied": True, "ttl": 1})
print("DNS", st, ok(res) or st in (400, 409))

print("\n=== DONE ===")
print("WORKER_SECRET =", "<set, len %d>" % len(WORKER_SECRET))
print("ADMIN_API_TOKEN =", "<set, len %d>" % len(ADMIN_API_TOKEN))
print("ENDPOINT = https://blog.tmoc.qzz.io")
if GH_CLIENT_SECRET:
    print("PROD MODE 已启用（AUTH_GITHUB_CLIENT_SECRET 已绑定）—— 真实 GitHub OAuth 生效")
else:
    print("DEV MODE 开启（未传 GH_CLIENT_SECRET）—— 配置真实 OAuth 后重跑即转生产模式")
    print("  翻生产: GH_CLIENT_ID=xxx GH_CLIENT_SECRET=yyy python deploy.py")
