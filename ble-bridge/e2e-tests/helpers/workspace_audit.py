"""Non-vacuous workspace, manifest, Gradle, APK, Swift, and offline-security audit helpers."""

from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent.parent
_ACTIVE_ROOT: Path = Path(os.environ.get("BLE_BRIDGE_ROOT", str(_DEFAULT_ROOT))).resolve()

_GRADLE_CACHE: Dict[Tuple[str, str], "GradleRunResult"] = {}

DEFAULT_JAVA_HOME = r"C:\Program Files\Java\jdk-25.0.2"

PROHIBITED_PERMISSIONS: Tuple[str, ...] = (
    "android.permission.INTERNET",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.READ_EXTERNAL_STORAGE",
)

PROHIBITED_ALWAYS_PATTERNS: Tuple[str, ...] = (
    r"com\.itellapp",
    r"itellapp\.com",
    r"itellapp\.ir",
    r"support@itellapp\.com",
    r"raw\.githubusercontent\.com",
    r"\bipwho\b",
    r"itell://license",
    r"itell://signin",
    r"itell-adv-v1",
    r"\bitell_device\b",
    r"\bitellpair\b",
    r"7e1a0001",
    r"7e1a0002",
    r"7e1a0003",
    r"7e1a0f01",
    r"172\.27\.77",
)

PROHIBITED_FEATURE_IDENTIFIERS: Tuple[str, ...] = (
    r"\bgenuine_req\b",
    r'"genuine"',
    r"playintegrity",
    r"safetynet",
    r"\blic_warned\b",
    r"\bsales_open\b",
    r"\binstallUpdate\b",
    r"\bUPDATE_AGE\b",
    r"\bsup_empty\b",
    r"\bTetheringManager\b",
    r"\bstartTether\b",
    r"\bstopTether\b",
    r"\btetherState\b",
    r"\bstartTetherBand\b",
    r"\bft_open\b",
    r"\bft_close\b",
    r"\bft_pause\b",
    r"\bft_resume\b",
    r"\bShareActivity\b",
    r"\bphotos_req\b",
    r"\bsocks5\b",
    r"\bvpnOwner\b",
)

PROHIBITED_COMMERCIAL_PATTERNS: Tuple[str, ...] = (
    PROHIBITED_ALWAYS_PATTERNS + PROHIBITED_FEATURE_IDENTIFIERS
)

PROHIBITED_RUNTIME_NET_NON_URL_PATTERNS: Tuple[str, ...] = (
    r"\bHttpURLConnection\b",
    r"\bOkHttpClient\b",
    r"\bRetrofit\b",
    r"\bURLSession\b",
    r"\bjava\.net\.URL\s*\(",
)

PROHIBITED_RUNTIME_NET_PATTERNS: Tuple[str, ...] = PROHIBITED_RUNTIME_NET_NON_URL_PATTERNS + (
    r"https?://",
)

ALLOWED_XML_URL_PREFIXES: Tuple[str, ...] = (
    "http://schemas.android.com/",
    "http://www.w3.org/",
)

ALLOWED_GRADLE_URL_HOSTS: Tuple[str, ...] = (
    "https://dl.google.com/",
    "https://repo.maven.apache.org/",
    "https://services.gradle.org/",
    "https://plugins.gradle.org/",
    "https://jcenter.bintray.com/",
)

ALLOWED_DOC_URL_HOSTS: frozenset[str] = frozenset({
    "127.0.0.1",
    "localhost",
    "datatracker.ietf.org",
    "tools.ietf.org",
    "www.rfc-editor.org",
    "developer.android.com",
    "developer.apple.com",
    "schemas.android.com",
})

ALLOWED_JSON_URL_HOSTS: frozenset[str] = frozenset({
    "127.0.0.1",
    "localhost",
})

_MD_EXCLUSION_HEADING_RE = re.compile(
    r"\b(?:exclud\w*|prohibit\w*|forbidden|strictly\s+excluded)\b",
    re.IGNORECASE,
)
_MD_NEGATION_RE = re.compile(
    r"\b(?:no|not|never|must\s+not|shall\s+not|exclude[ds]?|excluding|prohibit(?:ed|s)?|omit(?:ted|s)?|forbidden|absent)\b",
    re.IGNORECASE,
)


@dataclass
class GradleRunResult:
    command: List[str]
    returncode: int
    stdout: str
    stderr: str
    tests_total: int = 0
    tests_failures: int = 0
    tests_errors: int = 0
    tests_skipped: int = 0
    xml_reports: List[Path] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.xml_reports is None:
            self.xml_reports = []


def set_ble_bridge_root(path: Path) -> None:
    global _ACTIVE_ROOT
    _ACTIVE_ROOT = Path(path).resolve()


def get_ble_bridge_root() -> Path:
    return _ACTIVE_ROOT


def clear_gradle_cache() -> None:
    _GRADLE_CACHE.clear()


def require_file(rel_path: str, feature: str, root: Optional[Path] = None) -> Path:
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    target = base / rel_path
    if not target.is_file():
        raise AssertionError(f"[MISSING DELIVERABLE][{feature}] Expected file not found: {target}")
    return target


def require_dir(rel_path: str, feature: str, root: Optional[Path] = None) -> Path:
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    target = base / rel_path
    if not target.is_dir():
        raise AssertionError(f"[MISSING DELIVERABLE][{feature}] Expected directory not found: {target}")
    return target


def read_text_utf8(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def require_all_patterns(
    path: Path,
    patterns: Sequence[str],
    feature: str,
    flags: int = 0,
) -> str:
    text = read_text_utf8(path)
    missing: List[str] = []
    for pat in patterns:
        if re.search(pat, text, flags) is None:
            missing.append(pat)
    if missing:
        raise AssertionError(
            f"[CONTRACT FAILURE][{feature}] Missing {len(missing)} required pattern(s) in {path}: "
            + ", ".join(repr(p) for p in missing[:6])
        )
    return text


def require_any_pattern(
    path: Path,
    patterns: Sequence[str],
    feature: str,
    flags: int = 0,
) -> str:
    text = read_text_utf8(path)
    for pat in patterns:
        if re.search(pat, text, flags) is not None:
            return text
    raise AssertionError(
        f"[CONTRACT FAILURE][{feature}] None of expected patterns found in {path}: "
        + ", ".join(repr(p) for p in patterns[:6])
    )


def require_all_patterns_combined(
    paths: Sequence[Path],
    patterns: Sequence[str],
    feature: str,
    flags: int = 0,
) -> str:
    combined = "\n".join(read_text_utf8(p) for p in paths)
    missing: List[str] = []
    for pat in patterns:
        if re.search(pat, combined, flags) is None:
            missing.append(pat)
    if missing:
        names = ", ".join(str(p) for p in paths)
        raise AssertionError(
            f"[CONTRACT FAILURE][{feature}] Missing {len(missing)} required pattern(s) across [{names}]: "
            + ", ".join(repr(p) for p in missing[:6])
        )
    return combined


def assert_absent_patterns(
    path: Path,
    patterns: Sequence[str],
    feature: str,
    flags: int = 0,
    ignore_line_substrings: Sequence[str] = (),
    multiline: bool = False,
) -> None:
    text = read_text_utf8(path)
    if multiline:
        for pat in patterns:
            m = re.search(pat, text, flags)
            if m is not None:
                line_no = text[:m.start()].count("\n") + 1
                snippet = m.group(0).strip().replace("\n", " ")[:160]
                raise AssertionError(
                    f"[SECURITY VIOLATION][{feature}] Prohibited pattern {pat!r} in {path}:{line_no}: {snippet}"
                )
        return
    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        if any(ign in line for ign in ignore_line_substrings):
            continue
        for pat in patterns:
            if re.search(pat, line, flags) is not None:
                raise AssertionError(
                    f"[SECURITY VIOLATION][{feature}] Prohibited pattern {pat!r} in {path}:{line_no}: {line.strip()[:160]}"
                )


def _line_has_non_comment_code(text: str, is_swift: bool = False) -> List[bool]:
    """Return a list of booleans (one per line) indicating whether each line has any non-comment, non-whitespace token."""
    lines = text.splitlines()
    if not lines:
        return []
    line_flags: List[bool] = [False] * len(lines)
    i = 0
    n = len(text)
    line_idx = 0
    in_line_comment = False
    block_comment_depth = 0
    # Stack of (is_multiline, hash_count, interp_paren_balance)
    str_stack: List[Tuple[bool, int]] = []
    interp_parens: List[int] = []  # paren depth inside current string interpolation

    def mark_code() -> None:
        if line_idx < len(line_flags):
            line_flags[line_idx] = True

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_idx += 1
            in_line_comment = False
            if str_stack and not interp_parens and not str_stack[-1][0]:
                # Unterminated single-line string resets at newline for resilience here
                str_stack.pop()
            i += 1
            continue

        if in_line_comment:
            i += 1
            continue

        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_comment_depth -= 1
                i += 2
                continue
            i += 1
            continue

        if str_stack and not interp_parens:
            mark_code()
            is_ml, hcount = str_stack[-1]
            if ch == "\\" and text[i + 1:i + 1 + hcount] == "#" * hcount:
                j = i + 1 + hcount
                if j < n and text[j] == "(":
                    interp_parens.append(1)
                    i = j + 1
                    continue
                i = j + 1 if j < n else j
                continue
            if hcount == 0 and ch == "\\" and nxt:
                i += 2
                continue
            if is_ml and text[i:i + 3 + hcount] == '"""' + ("#" * hcount):
                str_stack.pop()
                i += 3 + hcount
                continue
            if not is_ml and text[i:i + 1 + hcount] == '"' + ("#" * hcount):
                str_stack.pop()
                i += 1 + hcount
                continue
            i += 1
            continue

        # Normal code (or inside string interpolation)
        if ch in (" ", "\t", "\r"):
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            i += 2
            continue

        mark_code()

        if is_swift and ch == "#":
            k = 0
            while i + k < n and text[i + k] == "#":
                k += 1
            if i + k < n and text[i + k] == '"':
                if text[i + k:i + k + 3] == '"""':
                    str_stack.append((True, k))
                    i = i + k + 3
                    continue
                str_stack.append((False, k))
                i = i + k + 1
                continue
        if text[i:i + 3] == '"""':
            str_stack.append((True, 0))
            i += 3
            continue
        if ch == '"':
            str_stack.append((False, 0))
            i += 1
            continue

        if interp_parens:
            if ch == "(":
                interp_parens[-1] += 1
            elif ch == ")":
                interp_parens[-1] -= 1
                if interp_parens[-1] == 0:
                    interp_parens.pop()
        i += 1

    return line_flags


def assert_clean_code_file(path: Path, feature: str) -> None:
    """Enforce commercial/feature bans on all lines and runtime-net checks (skipping pure comments for https?://)."""
    assert_absent_patterns(path, PROHIBITED_COMMERCIAL_PATTERNS, feature)
    assert_absent_patterns(path, PROHIBITED_RUNTIME_NET_NON_URL_PATTERNS, feature)
    text = read_text_utf8(path)
    is_swift = path.suffix.lower() == ".swift"
    code_flags = _line_has_non_comment_code(text, is_swift=is_swift)
    for line_no, line in enumerate(text.splitlines(), start=1):
        has_code = code_flags[line_no - 1] if line_no - 1 < len(code_flags) else True
        if not has_code:
            continue
        if re.search(r"https?://", line) is not None:
            raise AssertionError(
                f"[SECURITY VIOLATION][{feature}] Prohibited pattern 'https?://' in {path}:{line_no}: {line.strip()[:160]}"
            )


def _scan_markdown_file(path: Path, feature: str) -> None:
    """Scan a Markdown file: always enforce PROHIBITED_ALWAYS_PATTERNS; enforce feature identifiers unless negated in exclusion section; restrict URLs."""
    text = read_text_utf8(path)
    exclusion_heading_level: Optional[int] = None
    for line_no, line in enumerate(text.splitlines(), start=1):
        m_head = re.match(r"^\s*(#{1,6})\s+(.*)$", line)
        if m_head:
            lvl = len(m_head.group(1))
            htext = m_head.group(2)
            if _MD_EXCLUSION_HEADING_RE.search(htext):
                exclusion_heading_level = lvl
            elif exclusion_heading_level is not None and lvl <= exclusion_heading_level:
                exclusion_heading_level = None

        for pat in PROHIBITED_ALWAYS_PATTERNS:
            if re.search(pat, line) is not None:
                raise AssertionError(
                    f"[SECURITY VIOLATION][{feature}] Prohibited pattern {pat!r} in {path}:{line_no}: {line.strip()[:160]}"
                )

        allow_negated_ident = (
            exclusion_heading_level is not None and _MD_NEGATION_RE.search(line) is not None
        )
        if not allow_negated_ident:
            for pat in PROHIBITED_FEATURE_IDENTIFIERS:
                if re.search(pat, line) is not None:
                    raise AssertionError(
                        f"[SECURITY VIOLATION][{feature}] Prohibited pattern {pat!r} in {path}:{line_no}: {line.strip()[:160]}"
                    )

        urls = re.findall(r"https?://[^\s\"'<>)]+", line)
        for url in urls:
            url_clean = url.rstrip(".,;:)`]")
            host = (urlparse(url_clean).hostname or "").lower()
            if host not in ALLOWED_DOC_URL_HOSTS:
                raise AssertionError(
                    f"[SECURITY VIOLATION][{feature}] External URL {url!r} in {path}:{line_no}"
                )


def scan_tree_for_prohibited(
    root: Path,
    feature: str,
    include_docs: bool = True,
) -> List[Path]:
    """Scan all source, config, manifest, and Swift files under root for prohibited patterns."""
    scanned: List[Path] = []
    allowed_exts = {".kt", ".java", ".aidl", ".xml", ".kts", ".gradle", ".properties", ".swift", ".json", ".md"}
    scan_dirs = ["android", "ios-companion"]
    if include_docs:
        scan_dirs.append("docs")

    for sub in scan_dirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            # Skip build artifacts, gradle cache, and e2e-tests
            if (
                "/build/" in rel
                or "/.gradle/" in rel
                or "/.build/" in rel
                or rel.startswith("e2e-tests/")
                or p.suffix.lower() not in allowed_exts
            ):
                continue
            scanned.append(p)
            ext = p.suffix.lower()
            if ext == ".md":
                _scan_markdown_file(p, feature)
            elif ext in {".kt", ".java", ".aidl", ".swift"}:
                assert_clean_code_file(p, feature)
            elif ext == ".xml":
                assert_absent_patterns(p, PROHIBITED_COMMERCIAL_PATTERNS, feature)
                assert_absent_patterns(p, PROHIBITED_PERMISSIONS, feature)
                assert_absent_patterns(
                    p,
                    PROHIBITED_RUNTIME_NET_PATTERNS,
                    feature,
                    ignore_line_substrings=ALLOWED_XML_URL_PREFIXES,
                )
            elif ext in {".kts", ".gradle", ".properties"}:
                assert_absent_patterns(p, PROHIBITED_COMMERCIAL_PATTERNS, feature)
                assert_absent_patterns(p, PROHIBITED_RUNTIME_NET_NON_URL_PATTERNS, feature)
                text = read_text_utf8(p)
                code_flags = (
                    _line_has_non_comment_code(text, is_swift=False)
                    if ext in {".kts", ".gradle"}
                    else None
                )
                for line_no, line in enumerate(text.splitlines(), start=1):
                    if code_flags is not None and (line_no - 1 < len(code_flags)) and not code_flags[line_no - 1]:
                        continue
                    urls = re.findall(r"https?://[^\s\"'<>)]+", line)
                    for url in urls:
                        if not any(url.startswith(ok) for ok in ALLOWED_GRADLE_URL_HOSTS):
                            raise AssertionError(
                                f"[SECURITY VIOLATION][{feature}] Non-build-repo URL {url!r} in {p}:{line_no}"
                            )
            elif ext == ".json":
                assert_absent_patterns(p, PROHIBITED_COMMERCIAL_PATTERNS, feature)
                text = read_text_utf8(p)
                for line_no, line in enumerate(text.splitlines(), start=1):
                    urls = re.findall(r"https?://[^\s\"'<>)]+", line)
                    for url in urls:
                        url_clean = url.rstrip(".,;:)`]")
                        host = (urlparse(url_clean).hostname or "").lower()
                        if host not in ALLOWED_JSON_URL_HOSTS:
                            raise AssertionError(
                                f"[SECURITY VIOLATION][{feature}] External URL {url!r} in {p}:{line_no}"
                            )
    return scanned


def get_local_sdk_dir(root: Optional[Path] = None) -> Optional[Path]:
    """Read android/local.properties sdk.dir if present."""
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    local_props = base / "android" / "local.properties"
    if not local_props.is_file():
        return None
    for line in read_text_utf8(local_props).splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip() == "sdk.dir":
            val = v.strip().replace("\\:", ":").replace("\\\\", "\\")
            if val:
                return Path(val)
    return None


def get_java_env(root: Optional[Path] = None) -> Dict[str, str]:
    """Return environment preferring tools/jdk-21, with GRADLE_USER_HOME/ANDROID_HOME and javapath stripped."""
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    env = os.environ.copy()
    local_jdk = base / "tools" / "jdk-21"
    if (local_jdk / "bin" / "java.exe").is_file():
        java_home = str(local_jdk)
    else:
        java_home = env.get("JAVA_HOME", "")
        if not java_home or not Path(java_home, "bin", "java.exe").is_file():
            java_home = DEFAULT_JAVA_HOME
    env["JAVA_HOME"] = java_home
    java_bin = str(Path(java_home) / "bin")
    existing_path = env.get("PATH", "")
    parts = [p for p in existing_path.split(os.pathsep) if p and "javapath" not in p.lower()]
    env["PATH"] = java_bin + os.pathsep + os.pathsep.join(parts)

    gradle_user_home = base / "tools" / ".gradle"
    if gradle_user_home.is_dir():
        env["GRADLE_USER_HOME"] = str(gradle_user_home)

    android_sdk = base / "tools" / "android-sdk"
    if android_sdk.is_dir():
        env["ANDROID_HOME"] = str(android_sdk)
        env["ANDROID_SDK_ROOT"] = str(android_sdk)

    return env


def _parse_junit_xml_dir(results_dir: Path) -> Tuple[int, int, int, int, List[Path]]:
    if not results_dir.is_dir():
        return 0, 0, 0, 0, []
    xml_files = sorted(results_dir.glob("TEST-*.xml"))
    total = failures = errors = skipped = 0
    for xf in xml_files:
        root = ET.parse(xf).getroot()
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
        for s in suites:
            total += int(s.attrib.get("tests", "0"))
            failures += int(s.attrib.get("failures", "0"))
            errors += int(s.attrib.get("errors", "0"))
            skipped += int(s.attrib.get("skipped", "0"))
    return total, failures, errors, skipped, xml_files


def _decode_subprocess_output(val: object) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def run_gradle_task(task: str, feature: str, root: Optional[Path] = None) -> GradleRunResult:
    """Run gradlew.bat <task> once per (root, task) per runner session."""
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    cache_key = (str(base), task)
    if cache_key in _GRADLE_CACHE:
        return _GRADLE_CACHE[cache_key]

    gradlew = require_file("android/gradlew.bat", feature, root=base)
    android_dir = gradlew.parent
    cmd = ["cmd.exe", "/c", str(gradlew), task, "--no-daemon", "--console=plain"]
    if (base / "tools" / ".gradle").is_dir() or os.environ.get("BLE_BRIDGE_GRADLE_OFFLINE") == "1":
        cmd.append("--offline")
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(android_dir),
            env=get_java_env(base),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        res = GradleRunResult(
            command=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
        if task == "test":
            results_dir = android_dir / "app" / "build" / "test-results" / "testDebugUnitTest"
            t, f, e, s, xmls = _parse_junit_xml_dir(results_dir)
            res.tests_total = t
            res.tests_failures = f
            res.tests_errors = e
            res.tests_skipped = s
            res.xml_reports = xmls
    except subprocess.TimeoutExpired as exc:
        out_s = _decode_subprocess_output(exc.stdout)
        err_s = _decode_subprocess_output(exc.stderr)
        timeout_msg = "Gradle task timed out after 600s"
        res = GradleRunResult(
            command=cmd,
            returncode=-1,
            stdout=out_s,
            stderr=f"{err_s}\n{timeout_msg}".strip(),
        )
    _GRADLE_CACHE[cache_key] = res
    return res


def run_gradle_test(feature: str, root: Optional[Path] = None) -> GradleRunResult:
    res = run_gradle_task("test", feature, root=root)
    if res.returncode != 0:
        tail = (res.stdout + "\n" + res.stderr)[-2000:]
        raise AssertionError(f"[BUILD/TEST FAILURE][{feature}] gradlew test exited {res.returncode}:\n{tail}")
    if res.tests_total <= 0 or not res.xml_reports:
        raise AssertionError(f"[CONTRACT FAILURE][{feature}] No JUnit XML test reports generated under testDebugUnitTest")
    if res.tests_failures > 0 or res.tests_errors > 0 or res.tests_skipped > 0:
        raise AssertionError(
            f"[TEST FAILURE][{feature}] Gradle unit tests failed: total={res.tests_total}, "
            f"failures={res.tests_failures}, errors={res.tests_errors}, skipped={res.tests_skipped}"
        )
    return res


def run_gradle_assemble_debug(feature: str, root: Optional[Path] = None) -> Path:
    res = run_gradle_task("assembleDebug", feature, root=root)
    if res.returncode != 0:
        tail = (res.stdout + "\n" + res.stderr)[-2000:]
        raise AssertionError(f"[BUILD FAILURE][{feature}] gradlew assembleDebug exited {res.returncode}:\n{tail}")
    apk = require_file("android/app/build/outputs/apk/debug/app-debug.apk", feature, root=root)
    if apk.stat().st_size < 1024:
        raise AssertionError(f"[CONTRACT FAILURE][{feature}] Built APK is unexpectedly small: {apk.stat().st_size} B")
    return apk


def inspect_apk(apk_path: Path, feature: str, root: Optional[Path] = None) -> Dict[str, str]:
    """Validate APK zip structure and merged manifest via aapt2 (if available) + binary string scan."""
    base = get_ble_bridge_root() if root is None else Path(root).resolve()
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = set(zf.namelist())
        for req in ("AndroidManifest.xml", "resources.arsc"):
            if req not in names:
                raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK missing {req}: {apk_path}")
        dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
        if not dex_files:
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK missing classes*.dex: {apk_path}")
        manifest_raw = zf.read("AndroidManifest.xml")

    # Binary AndroidManifest.xml encodes strings in UTF-16LE (or UTF-8); scan both encodings for prohibited strings.
    for enc in ("utf-8", "utf-16le"):
        for perm in PROHIBITED_PERMISSIONS:
            if perm.encode(enc) in manifest_raw:
                raise AssertionError(f"[SECURITY VIOLATION][{feature}] Merged APK manifest contains {perm}")
        for bad in (b"com.itellapp", b"itellapp.com", b"itell://license", b"ShareActivity"):
            decoded_bad = bad.decode("ascii").encode(enc)
            if decoded_bad in manifest_raw:
                raise AssertionError(f"[SECURITY VIOLATION][{feature}] Merged APK manifest contains {bad!r}")

    badging_out = ""
    aapt2_candidates = sorted((base / "tools").rglob("aapt2.exe")) if (base / "tools").exists() else []
    if not aapt2_candidates:
        local_sdk = get_local_sdk_dir(base)
        if local_sdk is not None and (local_sdk / "build-tools").is_dir():
            aapt2_candidates = sorted((local_sdk / "build-tools").rglob("aapt2.exe"))
    if aapt2_candidates:
        aapt2 = aapt2_candidates[0]
        proc = subprocess.run(
            [str(aapt2), "dump", "badging", str(apk_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if proc.returncode != 0:
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] aapt2 dump badging failed: {proc.stderr}")
        badging_out = proc.stdout
        if "name='com.blebridge.android'" not in badging_out:
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK package is not com.blebridge.android")
        if "sdkVersion:'31'" not in badging_out and "minSdkVersion:'31'" not in badging_out:
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK minSdkVersion is not 31")
        if "targetSdkVersion:'35'" not in badging_out:
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK targetSdkVersion is not 35")
        for perm in PROHIBITED_PERMISSIONS:
            if perm in badging_out:
                raise AssertionError(f"[SECURITY VIOLATION][{feature}] aapt2 badging reports prohibited {perm}")
    else:
        # Verify package name in binary manifest string pool
        if ("com.blebridge.android".encode("utf-16le") not in manifest_raw
                and b"com.blebridge.android" not in manifest_raw):
            raise AssertionError(f"[CONTRACT FAILURE][{feature}] APK manifest missing com.blebridge.android")

    return {"badging": badging_out, "dex_count": str(len(dex_files))}


_SWIFT_REGEX_PREFIX_KEYWORDS = frozenset({
    "return", "throw", "try", "await", "in", "where", "case", "if", "else", "guard", "while", "repeat",
})


def _find_bare_swift_regex_end(text: str, start: int) -> Optional[int]:
    """If text[start] starts a valid single-line bare Swift regex literal /.../, return index after closing '/'."""
    n = len(text)
    if start + 1 >= n or text[start + 1] in (" ", "\t", "\r", "\n", "/", "*"):
        return None
    # Inspect preceding non-whitespace token to distinguish division from regex literal.
    k = start - 1
    while k >= 0 and text[k] in (" ", "\t", "\r"):
        k -= 1
    if k >= 0:
        prev = text[k]
        if prev in (")", "]", "}", '"', "'", "."):
            return None
        if prev.isalnum() or prev == "_":
            end_w = k + 1
            while k >= 0 and (text[k].isalnum() or text[k] == "_"):
                k -= 1
            word = text[k + 1:end_w]
            if word not in _SWIFT_REGEX_PREFIX_KEYWORDS:
                return None

    in_char_class = False
    j = start + 1
    while j < n:
        c = text[j]
        if c in ("\n", "\r"):
            return None
        if c == "\\":
            if j + 1 >= n or text[j + 1] in ("\n", "\r"):
                return None
            j += 2
            continue
        if c == "[" and not in_char_class:
            in_char_class = True
            j += 1
            continue
        if c == "]" and in_char_class:
            in_char_class = False
            j += 1
            continue
        if c == "/" and not in_char_class:
            return j + 1
        j += 1
    return None


def audit_swift_syntax(path: Path, feature: str) -> str:
    """Deterministic Swift lexical/structural parser verifying balanced delimiters, comments, raw/multiline strings, interpolation, and regex literals."""
    text = read_text_utf8(path)
    if not text.strip():
        raise AssertionError(f"[CONTRACT FAILURE][{feature}] Swift file is empty: {path}")

    # Stack entries: (opener_char, line_no, is_interp_opener)
    stack: List[Tuple[str, int, bool]] = []
    matching = {"}": "{", ")": "(", "]": "["}
    opening = {"{", "(", "["}
    # Active string literal stack: (is_multiline, hash_count, start_line)
    str_stack: List[Tuple[bool, int, int]] = []
    # Active interpolation stack: length of `stack` at the moment `\(` pushed its opener, or track via is_interp_opener!
    # We track `in_code` by comparing len(str_stack) == active_interp_count.
    active_interp_count = 0

    i = 0
    n = len(text)
    line = 1
    in_line_comment = False
    block_comment_depth = 0
    ext_regex_hashes: Optional[int] = None  # non-None when inside #/.../#

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            if str_stack and len(str_stack) > active_interp_count and not str_stack[-1][0]:
                raise AssertionError(
                    f"[SYNTAX ERROR][{feature}] Unterminated single-line string literal in {path}:{str_stack[-1][2]}"
                )
            line += 1
            in_line_comment = False
            i += 1
            continue

        if in_line_comment:
            i += 1
            continue

        if block_comment_depth > 0:
            if ch == "/" and nxt == "*":
                block_comment_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_comment_depth -= 1
                i += 2
                continue
            i += 1
            continue

        if ext_regex_hashes is not None:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    i += 1
                else:
                    i += 2
                continue
            if ch == "/" and text[i + 1:i + 1 + ext_regex_hashes] == "#" * ext_regex_hashes:
                i += 1 + ext_regex_hashes
                ext_regex_hashes = None
                continue
            i += 1
            continue

        if len(str_stack) > active_interp_count:
            is_ml, hcount, _start_ln = str_stack[-1]
            # Escape or interpolation: \ followed by `hcount` '#' characters
            if ch == "\\" and text[i + 1:i + 1 + hcount] == "#" * hcount:
                j = i + 1 + hcount
                if j < n and text[j] == "(":
                    stack.append(("(", line, True))
                    active_interp_count += 1
                    i = j + 1
                    continue
                if j < n and text[j] != "\n":
                    i = j + 1
                else:
                    i = j
                continue
            if is_ml and text[i:i + 3 + hcount] == '"""' + ("#" * hcount):
                str_stack.pop()
                i += 3 + hcount
                continue
            if not is_ml and text[i:i + 1 + hcount] == '"' + ("#" * hcount):
                str_stack.pop()
                i += 1 + hcount
                continue
            i += 1
            continue

        # Code mode
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            block_comment_depth = 1
            i += 2
            continue

        if ch == "#":
            k = 0
            while i + k < n and text[i + k] == "#":
                k += 1
            if i + k < n and text[i + k] == '"':
                if text[i + k:i + k + 3] == '"""':
                    str_stack.append((True, k, line))
                    i = i + k + 3
                    continue
                str_stack.append((False, k, line))
                i = i + k + 1
                continue
            if i + k < n and text[i + k] == "/":
                ext_regex_hashes = k
                i = i + k + 1
                continue

        if text[i:i + 3] == '"""':
            str_stack.append((True, 0, line))
            i += 3
            continue
        if ch == '"':
            str_stack.append((False, 0, line))
            i += 1
            continue

        if ch == "/":
            regex_end = _find_bare_swift_regex_end(text, i)
            if regex_end is not None:
                i = regex_end
                continue

        if ch in opening:
            stack.append((ch, line, False))
        elif ch in matching:
            if not stack or stack[-1][0] != matching[ch]:
                raise AssertionError(
                    f"[SYNTAX ERROR][{feature}] Unmatched {ch!r} in {path}:{line}"
                )
            _, _, was_interp = stack.pop()
            if was_interp:
                active_interp_count -= 1
        i += 1

    if block_comment_depth > 0:
        raise AssertionError(f"[SYNTAX ERROR][{feature}] Unterminated block comment in {path}")
    if ext_regex_hashes is not None:
        raise AssertionError(f"[SYNTAX ERROR][{feature}] Unterminated extended regex literal in {path}")
    if str_stack:
        raise AssertionError(f"[SYNTAX ERROR][{feature}] Unterminated string literal in {path}:{str_stack[-1][2]}")
    if stack:
        opener, open_line, _ = stack[-1]
        raise AssertionError(f"[SYNTAX ERROR][{feature}] Unclosed {opener!r} opened at {path}:{open_line}")
    return text


def extract_all_strings_and_hex(text: str) -> List[str]:
    """Extract double-quoted string literals from Kotlin/Swift/Markdown for parity checks."""
    return re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', text)


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", k.lower())


def find_vector_value(obj: object, *candidate_names: str) -> Optional[object]:
    """Recursively search a JSON dict/list for the first matching normalized key."""
    targets = {_norm_key(c) for c in candidate_names}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _norm_key(str(k)) in targets:
                return v
        for v in obj.values():
            found = find_vector_value(v, *candidate_names)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = find_vector_value(item, *candidate_names)
            if found is not None:
                return found
    return None


def decode_vector_bytes(val: object, b64url_decode_fn) -> bytes:
    """Decode hex or unpadded Base64URL vector byte strings."""
    if not isinstance(val, str) or not val:
        raise ValueError(f"Expected non-empty hex/b64url string, got {val!r}")
    if re.fullmatch(r"[0-9a-fA-F]+", val) and len(val) % 2 == 0:
        return bytes.fromhex(val)
    return b64url_decode_fn(val)


def load_test_vectors(feature: str, root: Optional[Path] = None) -> dict:
    """Require and parse docs/test_vectors.json as a JSON object."""
    import json
    path = require_file("docs/test_vectors.json", feature, root=root)
    raw = read_text_utf8(path)
    try:
        data = json.loads(raw)
    except Exception as exc:
        raise AssertionError(f"[CONTRACT FAILURE][{feature}] Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise AssertionError(f"[CONTRACT FAILURE][{feature}] docs/test_vectors.json must be a non-empty JSON object")
    return data


def assert_swift_references_vectors(sw_tests: Path, vectors: dict, feature: str) -> None:
    """Verify Swift test file embeds or dynamically loads real vector outputs from docs/test_vectors.json."""
    sw_text = read_text_utf8(sw_tests)
    sw_lower = sw_text.lower()

    expected_tokens: List[str] = []
    qp = vectors.get("qr_and_pair")
    if isinstance(qp, dict):
        for k in ("qr_payload", "pair_mac_hex", "pair_mac_b64url"):
            val = qp.get(k)
            if isinstance(val, str) and len(val) >= 12:
                expected_tokens.append(val)
    hk = vectors.get("hello_and_kdf")
    if isinstance(hk, dict):
        for k in (
            "iphoneToAndroidKey_32B_hex",
            "androidToIphoneKey_32B_hex",
            "macKey_32B_hex",
            "hello_ok_mac_hex",
            "hello_ok_mac_b64url",
            "shared_secret_64B_hex",
            "prk_32B_hex",
        ):
            val = hk.get(k)
            if isinstance(val, str) and len(val) >= 12:
                expected_tokens.append(val)
    adv = vectors.get("advertising_token")
    if isinstance(adv, dict):
        for k in ("adv_key_hex", "mfr_data_6B_hex"):
            val = adv.get(k)
            if isinstance(val, str) and len(val) >= 12:
                expected_tokens.append(val)
    chans = vectors.get("aes_gcm_channels")
    if isinstance(chans, dict):
        for entry in chans.values():
            if isinstance(entry, dict):
                for k in ("nonce_12B_hex", "ct_plus_tag_hex", "ct_plus_tag_b64url", "deflated_raw_hex"):
                    val = entry.get(k)
                    if isinstance(val, str) and len(val) >= 12:
                        expected_tokens.append(val)
    af = vectors.get("audio_frames")
    if isinstance(af, dict):
        for entry in af.values():
            if isinstance(entry, dict):
                val = entry.get("encoded_hex")
                if isinstance(val, str) and len(val) >= 12:
                    expected_tokens.append(val)

    matched = set()
    for tok in expected_tokens:
        is_hex = re.fullmatch(r"[0-9a-fA-F]+", tok) is not None
        if (tok.lower() in sw_lower) if is_hex else (tok in sw_text):
            matched.add(tok)

    if len(matched) >= 2:
        return

    # Also allow Swift tests that dynamically load test_vectors.json and reference its vector schema keys
    schema_keys = ("iphoneToAndroidKey", "androidToIphoneKey", "ct_plus_tag", "hello_ok_mac", "pair_mac", "mfr_data", "encoded_hex")
    schema_hits = sum(1 for k in schema_keys if k in sw_text)
    if "test_vectors.json" in sw_text and schema_hits >= 2:
        return

    raise AssertionError(
        f"[CONTRACT FAILURE][{feature}] {sw_tests} does not embed or reference real golden vector values from docs/test_vectors.json "
        f"(matched {len(matched)} output token(s), need >= 2)"
    )
