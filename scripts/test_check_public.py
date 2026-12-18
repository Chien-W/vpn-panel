"""Exercise the hooks locally with synthetic values and a disposable Git repository."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
GUARD = HERE / "scripts/check_public.py"
RULES = runpy.run_path(str(GUARD))
ROOT = RULES["ROOT"]
FAKE = "demo" + "@" + "example.invalid"


class Checks(unittest.TestCase):
    def test_sensitive_patterns(self):
        samples = [
            FAKE, "user" + "name: demo", "pass" + 'word = "sample"',
            "token" + "=sample", "账号" + "：示例", "gh" + "p_" + "a" * 30,
            "-----BEGIN " + "PRIVATE KEY-----", "demo" + ".internal",
            "https://" + "demo" + ".com:443", "https://" + "demo" + ".hosting",
            "10." + "0.0.1:443",
            "fd00" + "::1", "/Users" + "/demo", "/sub" + "/" + "0" * 32,
        ]
        for sample in samples:
            with self.subTest(index=samples.index(sample)):
                with self.assertRaises(SystemExit) as error:
                    RULES["inspect"](sample, "sample")
                self.assertNotIn(sample, str(error.exception))

    def test_public_examples(self):
        RULES["inspect"]("DELETE /api/v1/users/{id}/devices/{device}", "route")
        with self.assertRaises(SystemExit):
            RULES["inspect"]("/api/v1/users/7 " + "/users" + "/demo", "path")
        RULES["inspect"]("https://docs.example.org 192.0.2.1 2001:db8::1", "example")
        RULES["identity"]("demo <123+demo" + "@users.noreply.github.com>")
        with self.assertRaises(SystemExit):
            RULES["identity"]("demo <" + FAKE + ">")

    def test_git_hooks(self):
        clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        with tempfile.TemporaryDirectory(prefix="public-check-", dir=HERE / ".git" if (HERE / ".git").is_dir() else None) as path:
            def run(*cmd, stdin="", blocked=False):
                result = subprocess.run(cmd, cwd=path, env=clean_env, text=True,
                                        input=stdin, capture_output=True)
                self.assertEqual(result.returncode != 0, blocked, cmd[0])
                self.assertNotIn(FAKE, result.stderr)
                if blocked:
                    self.assertIn("已阻止发布", result.stderr)
                return result.stdout.strip()

            def git(*args, **kwargs):
                return run("git", *args, **kwargs)

            git("init", "-q")
            git("fetch", "-q", "--no-tags", str(HERE), ROOT)
            git("checkout", "-q", "--detach", ROOT)
            hooks = [HERE / ".githooks" / name for name in ("pre-commit", "commit-msg", "pre-push")]
            for folder, files in [("scripts", [GUARD]), (".githooks", hooks)]:
                out = Path(path, folder)
                out.mkdir()
                for source in files:
                    target = out / source.name
                    target.write_bytes(source.read_bytes())
                    target.chmod(source.stat().st_mode)
            run(sys.executable, "-I", "-B", str(GUARD), "setup")
            draft = Path(path, "demo.md")
            draft.write_text("safe\n")
            git("add", "demo.md")
            git("commit", "-qm", FAKE, blocked=True)
            git("commit", "-qm", "clean")
            good = git("rev-parse", "HEAD")

            def push(head, branch="heads/main", blocked=True):
                run(".githooks/pre-push", "origin", "local", blocked=blocked,
                    stdin=f"HEAD {head} refs/{branch} {ROOT}\n")

            push(good, blocked=False)
            push(good, "tags/demo")
            push(good, "heads/" + FAKE)
            draft.write_text(FAKE)
            git("add", "demo.md")
            draft.write_text("safe\n")
            git("commit", "-qm", "unsafe index", blocked=True)
            tree = git("write-tree")
            bad = git("commit-tree", tree, "-p", good, "-m", "intermediate")
            clean_tree = git("rev-parse", good + "^{tree}")
            push(git("commit-tree", clean_tree, "-p", bad, "-m", "reverted"))
            push(git("commit-tree", clean_tree, "-p", good, "-m", FAKE))
            push(git("-c", "user.email=" + FAKE, "commit-tree", clean_tree, "-p", good, "-m", "identity"))
            orphan = git("commit-tree", clean_tree, "-m", "unrelated")
            push(git("commit-tree", clean_tree, "-p", good, "-p", orphan, "-m", "merge"))
            git("add", "demo.md")
            Path(path, "config.yaml").write_text("demo")
            git("add", "-f", "config.yaml")
            git("commit", "-qm", "private file", blocked=True)
        self.assertFalse(Path(path).exists())


if __name__ == "__main__":
    unittest.main()
