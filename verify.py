import urllib.request, urllib.error, json, re, os

BASEDIR = os.path.dirname(os.path.abspath(__file__))
TOKEN = open(os.path.join(BASEDIR, ".admin_token")).read().strip()
BASE = "https://blog.tmoc.qzz.io"


def get(path, headers=None):
    h = {'User-Agent': 'Mozilla/5.0 (compatible; verify)'}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    req = urllib.request.Request(BASE + path, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def post(path, body, headers=None):
    h = {'content-type': 'application/json', 'User-Agent': 'Mozilla/5.0 (compatible; verify)'}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers=h, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def dev_session(gid):
    st, html = get("/api/auth/callback?dev_github_id=%s&admin=0&redirect=%s/reader" % (gid, BASE))
    m = re.search(r"localStorage\.setItem\('blog_session',\s*\"(.*?)\"\)", html)
    return m.group(1) if m else None


print("== 1. health ==")
print(get("/health"))

aid = "verify-test"
print("\n== 2. register article (acl=[timmoc]) ==")
print(post("/api/admin/article", {"id": aid, "k_article": "KEYBASE64", "iv": "IVBASE64", "acl": ["timmoc"]}, {"x-admin-token": TOKEN}))

print("\n== 3. dev login as timmoc (in acl) ==")
s1 = dev_session("timmoc")
print("got session:", bool(s1))

print("\n== 4. unlock as timmoc (expect k/iv) ==")
print(get("/api/unlock?article=%s" % aid, {"x-session": s1}))

print("\n== 5. dev login as alice (NOT in acl) ==")
s2 = dev_session("alice")
print("got session:", bool(s2))
print("unlock alice (expect 403 forbidden):")
print(get("/api/unlock?article=%s" % aid, {"x-session": s2}))

print("\n== 6. admin list ==")
print(get("/api/admin/articles", {"x-admin-token": TOKEN}))

print("\n== 7. bad session unlock (expect 401) ==")
print(get("/api/unlock?article=%s" % aid, {"x-session": "garbage"}))

print("\n== 8. admin without token (expect 403) ==")
print(get("/api/admin/articles"))
