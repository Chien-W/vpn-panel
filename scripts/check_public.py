"""Local publication checks. Never print matched text or private paths."""
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
# The reviewed public root provides the only exemptions for existing fixtures.
ROOT = "68bab410fdedd2caf3f2446d77ec63b4fe4ed0dd"
ANONYMOUS = "VPN Panel Contributors <noreply" + "@example.invalid>"
PUBLIC_ID = re.compile(r"([a-zA-Z0-9-]+) <(?:\d+\+)?\1[@]users\.noreply\.github\.com>")
SPECIAL = {
    ".gitignore", "Makefile", "go.mod", "go.sum", "config.example.yaml",
    "deploy/clash.template.yaml.example", "deploy/nginx-panel.conf.example",
    "deploy/nginx-subscription.conf.example", "deploy/vpn-panel.service",
    ".githooks/pre-commit", ".githooks/commit-msg", ".githooks/pre-push",
}
SOURCE = {".go", ".md", ".py", ".html", ".css", ".js", ".cjs", ".svg"}
RULES = {
    "邮箱或带身份的地址": r"[\w.+-]+@[\w-]+",
    "本机路径": r"(?<!/api/v1)/[Uu]sers/|/(?:home|root)/|[a-z]:[\\/]Users[\\/]",
    "密钥或令牌": r"-----BEGIN [A-Z ]*(?:KEY|CERTIFICATE)|(?:gh[pousr]_|github_pat_|sk-|xox[baprs]-)[\w-]{12,}|"
                 r"AKIA[A-Z0-9]{16}|Bearer\s+[\w./+=-]{10,}|ssh-(rsa|ed25519)\s+\S{20,}",
    "疑似账号或凭据": r"""(?<![\w])(?:[\w-]*[_-])?(?:user(?:name)?|account|login|pass(?:word|wd)?|pwd|"""
                  r"""token|secret|api[_-]?key|authorization|账号|用户名|密码|密钥|口令|令牌)"""
                  r"""['"]?\s*(?:[:=]=?|：)\s*(?:['"\x60][^\s'"\x60]|[\w@.+/-]+(?:\s|$|[,;&}]))""",
    "订阅或设备标识": r"/sub/[\w-]{12,}|[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}",
}
PRIVATE_PATH = re.compile(
    r"(?:^|/)(?:\.env\b|id_rsa|id_ed25519|\.htpasswd|secrets?/|private/|backups?/|exports?/|logs?/)", re.I
)
CHECKS = [(label, re.compile(pattern, re.I)) for label, pattern in RULES.items()]
DOMAIN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9-]+\.)+(?:com|org|net|io|me|app|dev|xyz|info|cloud|site|"
    r"online|top|tech|live|shop|work|pro|biz|local|internal|lan|home|corp|cn|us|uk|de|jp|hk|tw|cc|co|ai|ru|in|eu)(?![\w-])",
    re.I | re.ASCII,
)
PUBLIC_HOSTS = ("example.com", "example.net", "example.org", "github.com", "golang.org")
URL_HOST = re.compile(r"\b[a-z][a-z0-9+.-]*://([\w.-]+)", re.I)
ADDRESS = re.compile(r"(?<!\w)\d{1,3}(?:\.\d{1,3}){3}(?!\d)|(?<![\w:])(?:[\da-f]{0,4}:){2,7}[\da-f]{0,4}(?![\w:])", re.I | re.ASCII)
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def reject(where, reason):
    raise SystemExit(f"已阻止发布 · {where} · {reason}，请人工核查")


def inspect(line, where):
    for label, pattern in CHECKS:
        if pattern.search(line):
            reject(where, label)
    hosts = [m.group() for m in DOMAIN.finditer(line)]
    hosts.extend(name for name in URL_HOST.findall(line) if not name.replace(".", "").isdigit())
    for name in hosts:
        host = name.lower()
        if host == "localhost" or host.endswith((".invalid", ".test", ".example")):
            continue
        if not any(host == h or host.endswith("." + h) for h in PUBLIC_HOSTS):
            reject(where, "域名")
    for match in ADDRESS.finditer(line):
        try:
            addr = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        if not (addr.is_loopback or addr.is_unspecified or any(addr in n for n in DOC_NETS)):
            reject(where, "IP 地址")


def identity(value):
    if value != ANONYMOUS and not PUBLIC_ID.fullmatch(value):
        reject("提交身份", "请使用匿名身份或与公开用户名一致的 GitHub 隐私邮箱")


def files(tree):
    for entry in git("ls-tree", "-rz", tree).split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            mode, _, oid = meta.decode().split()
            yield path.decode(), mode, oid


def lines(oid):
    if int(git("cat-file", "-s", oid)) > 2 * 1024 * 1024:
        reject("文件", "超过 2 MiB")
    data = git("cat-file", "blob", oid)
    if b"\0" in data:
        reject("文件", "二进制内容")
    return data.decode().splitlines()


class Review:
    def __init__(self):
        self.base = {path: oid for path, _, oid in files(ROOT)}
        self.checked = set(self.base.items())
        self.original = {}

    def tree(self, tree):
        for index, (path, mode, oid) in enumerate(files(tree), 1):
            where = f"快照 {tree[:8]} 文件 #{index}"
            if mode not in {"100644", "100755"}:
                reject(where, "链接或子模块")
            if (path, oid) in self.checked:
                continue
            if PRIVATE_PATH.search(path) or (path not in SPECIAL and Path(path).suffix not in SOURCE):
                reject(where, "未批准的文件类型")
            inspect(path, where)
            if path in self.base and path not in self.original:
                self.original[path] = set(lines(self.base[path]))
            reviewed = self.original.get(path, set())
            for number, line in enumerate(lines(oid), 1):
                if line not in reviewed:
                    inspect(line, f"{where} 第 {number} 行")
            self.checked.add((path, oid))

    def history(self, head):
        if git("rev-list", "--max-parents=0", head).decode().split() != [ROOT]:
            reject("历史", "仅允许完整的公共仓库历史")
        for oid in git("rev-list", ROOT + ".." + head).decode().split():
            raw = git("cat-file", "commit", oid).decode()
            headers, msg = raw.split("\n\n", 1)
            for key in ("author ", "committer "):
                people = [h[len(key):].rsplit(" ", 2)[0] for h in headers.splitlines() if h.startswith(key)]
                if len(people) != 1:
                    reject("历史", "提交身份异常")
                identity(people[0])
            inspect(msg, "提交说明 " + oid[:8])
            self.tree(oid)


def main(action, *args):
    if action == "setup":
        name, address = ANONYMOUS[:-1].split(" <")
        git("config", "--local", "user.name", name)
        git("config", "--local", "user.email", address)
        git("config", "--local", "core.hooksPath", ".githooks")
        return
    review = Review()
    if action == "pre-push":
        for row in sys.stdin:
            _, head, dest, old = row.split()
            if not dest.startswith("refs/heads/") or head == "0" * 40:
                reject("推送", "仅允许更新公开分支")
            inspect(dest, "分支名")
            if old != "0" * 40:
                git("merge-base", "--is-ancestor", old, head)
            review.history(head)
    elif action == "commit-msg":
        inspect(Path(args[0]).read_text(encoding="utf-8"), "提交说明")
    elif action in ("pre-commit", "check"):
        for key in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            identity(git("var", key).decode().rsplit(" ", 2)[0])
        review.tree(git("write-tree").decode().strip())
        if action == "check":
            review.history("HEAD")
    else:
        reject("检查", "未知操作")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, UnicodeError, ValueError, subprocess.CalledProcessError):
        reject("检查失败", "请核对文件编码、完整历史和推送是否为快进更新")
