import os
import subprocess
from smolagents import tool

SKIP = {".git", "node_modules", "target", "__pycache__", ".idea", ".venv", "venv", "dist", "build"}
MAX_LISTED = 300

SENSITIVE_NAMES = {
    "id_rsa": "SSH private key",
    "id_ed25519": "SSH private key",
    "credentials.json": "credentials file",
    "secrets.json": "secrets file",
    ".npmrc": "may contain registry tokens",
    ".pypirc": "may contain upload tokens",
}
SENSITIVE_EXT = {".pem": "certificate/key", ".key": "private key", ".p12": "keystore", ".pfx": "keystore", ".jks": "keystore"}


def _root() -> str:
    return os.path.abspath(os.environ.get("REPO_ROOT", "."))


def _safe(path: str) -> str:
    root = _root()
    full = os.path.abspath(os.path.join(root, path))
    if full != root and not full.startswith(root + os.sep):
        raise ValueError("Path is outside the repository")
    return full


def _not_found(path: str) -> str:
    return f"ERROR: '{path}' does not exist in the repository. Use only paths returned by list_files('.')."


def _walk(full: str):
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
    """Lists ALL files under a directory of the repository, including every subfolder.
    One call returns the whole tree, so never write your own recursive function.

    Args:
        path: Directory relative to the repository root, e.g. '.' or 'src'.

    Returns:
        One file path (relative to the repository root) per line, or a string starting with 'ERROR'.
    """
    try:
        full = _safe(path or ".")
        if not os.path.isdir(full):
            return _not_found(path)
        files = sorted(rel.replace(os.sep, "/") for _, rel in _walk(full))
        if not files:
            return "Directory is empty."
        if len(files) > MAX_LISTED:
            files = files[:MAX_LISTED] + [f"... {len(files) - MAX_LISTED} more files; list a subfolder to see them."]
        print("\n".join(files), flush=True)
        return "\n".join(files)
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
        print(f"read_file: {path}", flush=True)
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
    """Scans source and config files for security weaknesses and hardcoded secrets with Semgrep.
    Supports many languages (Python, Java, JavaScript, TypeScript, Go, PHP, C# and others).

    Args:
        path: File or directory relative to the repository root ('.' for the whole repo).

    Returns:
        Semgrep findings with file, line, rule and explanation, or a string starting with 'ERROR'.
    """
    try:
        full = _safe(path or ".")
        if not os.path.exists(full):
            return _not_found(path)
        print(f"security_scan: {path}", flush=True)
        result = subprocess.run(
            ["semgrep", "scan", "--config", "p/security-audit", "--config", "p/secrets",
             "--metrics=off", "--disable-version-check", "."
             if full == _root() else os.path.relpath(full, _root())],
            cwd=_root(), capture_output=True, text=True, timeout=300,
        )
        if result.returncode != 0:
            return f"ERROR: Semgrep failed: {result.stderr[-2000:]}"
        if not result.stdout.strip():
            return f"Semgrep reported no findings.\n{result.stderr[-1000:]}"
        return result.stdout[:8000]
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
        print("find_sensitive_files", flush=True)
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
