import os
import re
from smolagents import tool

REPO_ROOT = os.path.abspath(os.environ.get("REPO_ROOT", "."))
SKIP = {".git", "node_modules", "target", "__pycache__", ".idea", ".venv", "venv", "dist", "build"}
MAX_FILE_BYTES = 500_000  # ამაზე დიდ ფაილებს სკანერი გამოტოვებს
MAX_FINDINGS = 40         # 7B მოდელის კონტექსტი არ გადაივსოს

# (id, სიმძიმე, regex, აღწერა, რეკომენდაცია)
SECURITY_RULES = [
    ("HARDCODED_SECRET", "HIGH",
     re.compile(r"""(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|auth)\b\s*[:=]\s*["'][^"'\s]{6,}["']"""),
     "Possible hardcoded credential",
     "Move secrets to environment variables or a secrets manager."),
    ("PRIVATE_KEY", "HIGH",
     re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
     "Private key committed to the repository",
     "Remove it, rotate the key and add it to .gitignore."),
    ("AWS_KEY", "HIGH",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "AWS access key id",
     "Revoke the key and use IAM roles / env variables."),
    ("EVAL_EXEC", "HIGH",
     re.compile(r"\b(eval|exec)\s*\("),
     "Dynamic code execution (eval/exec)",
     "Avoid eval/exec on any input; use ast.literal_eval or explicit parsing."),
    ("SHELL_INJECTION", "HIGH",
     re.compile(r"(shell\s*=\s*True|os\.system\s*\(|Runtime\.getRuntime\(\)\.exec)"),
     "Command execution that may allow shell injection",
     "Pass arguments as a list without a shell and validate input."),
    ("SQL_INJECTION", "HIGH",
     re.compile(r"""(?i)(execute|query)\s*\(\s*(f["']|["'][^"']*(select|insert|update|delete)[^"']*["']\s*(\+|%)|.*\.format\()"""),
     "SQL built via string concatenation/formatting",
     "Use parameterized queries / prepared statements."),
    ("UNSAFE_DESERIALIZATION", "HIGH",
     re.compile(r"(pickle\.loads?\(|marshal\.loads?\(|yaml\.load\((?!.*SafeLoader)|ObjectInputStream)"),
     "Unsafe deserialization",
     "Use json or yaml.safe_load; never deserialize untrusted data."),
    ("TLS_VERIFY_OFF", "MEDIUM",
     re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify)"),
     "TLS certificate verification disabled",
     "Keep certificate verification enabled."),
    ("WEAK_HASH", "MEDIUM",
     re.compile(r"(?i)(hashlib\.(md5|sha1)\(|MessageDigest\.getInstance\(\s*[\"'](MD5|SHA-?1)[\"'])"),
     "Weak hash algorithm (MD5/SHA-1)",
     "Use SHA-256+ (or bcrypt/argon2 for passwords)."),
    ("DEBUG_ON", "MEDIUM",
     re.compile(r"(?i)(debug\s*=\s*True|app\.run\(.*debug\s*=\s*True)"),
     "Debug mode enabled",
     "Disable debug mode in production."),
    ("XSS_SINK", "MEDIUM",
     re.compile(r"(\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\()"),
     "Possible XSS sink",
     "Escape/sanitize user input or use textContent."),
    ("INSECURE_RANDOM", "LOW",
     re.compile(r"\brandom\.(random|randint|choice)\(.*(token|password|secret|key)", re.I),
     "Non-cryptographic random used for a secret",
     "Use the secrets module / SecureRandom."),
    ("HTTP_URL", "LOW",
     re.compile(r"""["']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^"']+["']"""),
     "Plain HTTP URL",
     "Prefer HTTPS."),
]

SENSITIVE_NAMES = {
    ".env": "environment file, usually contains secrets",
    "id_rsa": "SSH private key",
    "id_ed25519": "SSH private key",
    "credentials.json": "credentials file",
    "secrets.json": "secrets file",
    ".npmrc": "may contain registry tokens",
    ".pypirc": "may contain upload tokens",
}
SENSITIVE_EXT = {".pem": "certificate/key", ".key": "private key", ".p12": "keystore", ".pfx": "keystore", ".jks": "keystore"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".c", ".cpp",
            ".rs", ".sh", ".yml", ".yaml", ".json", ".xml", ".properties", ".env", ".html", ".sql", ".gradle"}


def _root() -> str:
    return os.path.abspath(os.environ.get("REPO_ROOT", REPO_ROOT))


def _safe(path: str) -> str:
    root = _root()
    full = os.path.abspath(os.path.join(root, path))
    if full != root and not full.startswith(root + os.sep):
        raise ValueError("Path is outside the repository")
    return full


def _entries(full: str) -> str:
    entries = sorted(e for e in os.listdir(full) if e not in SKIP)
    if not entries:
        return "Directory is empty."
    return "\n".join(
        e + "/" if os.path.isdir(os.path.join(full, e)) else e
        for e in entries
    )


def _not_found(path: str) -> str:
    return (
        f"ERROR: '{path}' does not exist in the repository. "
        f"Use only real paths. Files in the repository root:\n{_entries(_root())}"
    )


def _walk(full: str):
    """Yields (absolute_path, path_relative_to_repo) for all non-skipped files."""
    root = _root()
    if os.path.isfile(full):
        yield full, os.path.relpath(full, root)
        return
    for dirpath, dirnames, filenames in os.walk(full):
        dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in filenames:
            p = os.path.join(dirpath, name)
            yield p, os.path.relpath(p, root)


@tool
def list_files(path: str = ".") -> str:
    """Lists files and folders inside a directory of the repository (folders end with '/').

    Args:
        path: Directory relative to the repository root, e.g. '.' or 'src'.

    Returns:
        One entry per line, or a string starting with 'ERROR' if the path is invalid.
    """
    try:
        full = _safe(path or ".")
        if not os.path.isdir(full):
            return _not_found(path)
        return _entries(full)
    except Exception as e:
        return f"ERROR: {e}"


@tool
def read_file(path: str, max_chars: int = 3000) -> str:
    """Reads a text file from the repository.

    Args:
        path: File path relative to the repository root, taken from list_files output.
        max_chars: Maximum number of characters to return (default 3000).

    Returns:
        The file text (truncated with a note if longer), or a string starting with 'ERROR'.
    """
    try:
        max_chars = max_chars if isinstance(max_chars, int) and max_chars > 0 else 3000
        full = _safe(path)
        if not os.path.isfile(full):
            return _not_found(path)
        try:
            with open(full, encoding="utf-8") as f:
                text = f.read()
        except UnicodeDecodeError:
            return f"ERROR: '{path}' is a binary or non-UTF-8 file and cannot be read as text."
        if not text.strip():
            return f"File '{path}' is empty."
        if len(text) > max_chars:
            return text[:max_chars] + f"\n... [truncated, {len(text)} chars total]"
        return text
    except Exception as e:
        return f"ERROR: {e}"


@tool
def security_scan(path: str = ".") -> str:
    """Scans source/config files for common security weaknesses (hardcoded secrets, eval/exec,
    shell and SQL injection patterns, unsafe deserialization, disabled TLS verification,
    weak hashes, debug mode, XSS sinks). Pattern-based, so results are leads to verify, not proof.

    Args:
        path: File or directory relative to the repository root to scan ('.' for the whole repo).

    Returns:
        A report sorted by severity (HIGH, MEDIUM, LOW) with 'file:line [RULE] description - fix'
        per finding and a summary, or a string starting with 'ERROR'.
    """
    try:
        full = _safe(path or ".")
        if not os.path.exists(full):
            return _not_found(path)
        findings, scanned = [], 0
        for abs_p, rel in _walk(full):
            if os.path.splitext(abs_p)[1].lower() not in CODE_EXT and os.path.basename(abs_p) != ".env":
                continue
            if os.path.getsize(abs_p) > MAX_FILE_BYTES:
                continue
            try:
                with open(abs_p, encoding="utf-8") as f:
                    lines = f.read().splitlines()
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            for no, line in enumerate(lines, 1):
                if len(line) > 500:
                    continue  # minified/generated
                if "re.compile(" in line:
                    continue  # regex-ის განმარტებები (მათ შორის ამ სკანერის წესები) არ არის სისუსტე
                for rid, sev, rx, desc, fix in SECURITY_RULES:
                    if rx.search(line):
                        findings.append((sev, rel.replace(os.sep, "/"), no, rid, desc, fix, line.strip()[:100]))
        if not findings:
            return f"No pattern-based security issues found in {scanned} scanned files (this does not prove the code is secure)."
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        findings.sort(key=lambda f: (order[f[0]], f[1], f[2]))
        counts = {s: sum(1 for f in findings if f[0] == s) for s in order}
        out = [f"Scanned {scanned} files. Findings: HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}"]
        for sev, rel, no, rid, desc, fix, code in findings[:MAX_FINDINGS]:
            out.append(f"{sev} {rel}:{no} [{rid}] {desc} -> {fix}\n    code: {code}")
        if len(findings) > MAX_FINDINGS:
            out.append(f"... {len(findings) - MAX_FINDINGS} more findings omitted; scan a subfolder to see them.")
        return "\n".join(out)
    except Exception as e:
        return f"ERROR: {e}"


@tool
def find_sensitive_files() -> str:
    """Finds files that should normally not be committed to a repository (.env, private keys,
    keystores, credential files) and checks whether a .gitignore exists and covers them.

    Returns:
        A list of suspicious files with the reason, plus .gitignore status.
    """
    try:
        root = _root()
        hits = []
        for abs_p, rel in _walk(root):
            name = os.path.basename(abs_p)
            ext = os.path.splitext(name)[1].lower()
            reason = SENSITIVE_NAMES.get(name) or SENSITIVE_EXT.get(ext)
            if name.startswith(".env") and name not in (".env.example", ".env.sample"):
                reason = reason or "environment file, usually contains secrets"
            if reason:
                hits.append(f"{rel.replace(os.sep, '/')}: {reason}")
        gi = os.path.join(root, ".gitignore")
        if os.path.isfile(gi):
            with open(gi, encoding="utf-8", errors="ignore") as f:
                text = f.read()
            missing = [p for p in (".env", "*.pem", "*.key") if p not in text]
            gi_note = ".gitignore exists" + (f" but does not mention: {', '.join(missing)}" if missing else " and covers .env/*.pem/*.key")
        else:
            gi_note = "WARNING: no .gitignore file in the repository root"
        body = "\n".join(hits) if hits else "No sensitive files found."
        return f"{body}\n{gi_note}"
    except Exception as e:
        return f"ERROR: {e}"
