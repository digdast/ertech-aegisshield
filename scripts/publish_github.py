"""Publish ERTech AegisShield to GitHub and upload versioned release assets.

Reads the existing GitHub token from Windows Credential Manager strictly in memory:
- Never prints or logs the token.
- Never stores the token inside .git/config remote URLs.
- Always uses CREATE_NO_WINDOW via server.proc_utils on Windows.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import mimetypes
import sys
import urllib.error
import urllib.parse
import urllib.request
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import config
from server.proc_utils import run_hidden

CRED_TARGET = "LegacyGeneric:target=GitHub - https://api.github.com/digdast"


def _read_github_token() -> str:
    if sys.platform != "win32":
        raise RuntimeError("This helper reads Windows Credential Manager; set GITHUB_TOKEN in CI.")

    class CREDENTIAL_ATTRIBUTE(ctypes.Structure):
        _fields_ = [
            ("Keyword", wintypes.LPWSTR),
            ("Flags", wintypes.DWORD),
            ("ValueSize", wintypes.DWORD),
            ("Value", ctypes.POINTER(ctypes.c_byte)),
        ]

    class CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.POINTER(CREDENTIAL_ATTRIBUTE)),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    PCREDENTIAL = ctypes.POINTER(CREDENTIAL)
    advapi32 = ctypes.windll.advapi32
    advapi32.CredReadW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(PCREDENTIAL)]
    advapi32.CredReadW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]

    p_cred = PCREDENTIAL()
    if not advapi32.CredReadW(CRED_TARGET, 1, 0, ctypes.byref(p_cred)):
        raise RuntimeError("Could not read GitHub credential from Windows Credential Manager.")
    try:
        return ctypes.string_at(p_cred.contents.CredentialBlob, p_cred.contents.CredentialBlobSize).decode("utf-8")
    finally:
        advapi32.CredFree(p_cred)


def _gh_request(url: str, token: str, method: str = "GET", data: bytes | None = None, content_type: str = "application/json", accept: str = "application/vnd.github+json") -> tuple[int, bytes]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "User-Agent": "ERTech-AegisShield-Publisher",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _parse_changelog_chronological() -> list[dict[str, str]]:
    """Parse all CHANGELOG.md entries and return them oldest -> newest."""
    from scripts.build_release import parse_all_changelog_sections

    sections = parse_all_changelog_sections()
    return list(reversed(sections))


def _build_historical_notes(repo_full: str, entry: dict[str, str], prev_ver: str | None) -> str:
    ver = entry["version"].lstrip("v")
    tag = f"v{ver}"
    rel_date = entry["date"]
    changes_md = entry["body"].strip()
    compare_line = (
        f"- **Full Diff:** https://github.com/{repo_full}/compare/v{prev_ver}...{tag}\n"
        if prev_ver
        else ""
    )
    sha_block = ""
    sha_path = ROOT / "dist" / tag / "SHA256SUMS.txt"
    if sha_path.exists():
        lines = [ln.strip() for ln in sha_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        agent_line = next((ln for ln in lines if f"agent-v{ver}.zip" in ln), "")
        if agent_line:
            digest = agent_line.split()[0]
            sha_block = f"- **Agent Bundle SHA-256 (`ertech-aegisshield-agent-v{ver}.zip`):** `{digest}`\n"
    return (
        f"# ERTech AegisShield {tag} ({rel_date})\n\n"
        f"## What's Changed in {tag}\n\n"
        f"{changes_md}\n\n"
        f"---\n\n"
        f"{compare_line}"
        f"{sha_block}"
        f"- **Live Portal:** https://security.ertechlab.com\n"
        f"- **All Releases:** https://github.com/{repo_full}/releases\n"
        f"- **Full Changelog:** https://github.com/{repo_full}/blob/main/CHANGELOG.md\n"
        f"- **Build From Source:** https://github.com/{repo_full}/blob/main/docs/BUILD_FROM_SOURCE.md\n"
    )


def _ensure_local_tag(tag: str, fallback_commit: str) -> None:
    check = run_hidden(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], cwd=str(ROOT), capture_output=True, text=True)
    if check.returncode == 0:
        return
    run_hidden(["git", "tag", "-a", tag, fallback_commit, "-m", f"ERTech AegisShield {tag}"], cwd=str(ROOT), capture_output=True, text=True)


def sync_all_releases(token: str) -> int:
    """Ensure every CHANGELOG.md version has a Git tag & rich GitHub Release (latest=current APP_VERSION)."""
    repo_full = config.GITHUB_REPO
    latest_ver = config.APP_VERSION.lstrip("v")
    entries = _parse_changelog_chronological()
    if not entries:
        print("[ERROR] No versions found in CHANGELOG.md")
        return 1

    # Fetch remote tags first so we preserve exact commits for existing tags
    basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    extra_hdr = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"
    run_hidden(["git", "-c", extra_hdr, "fetch", "--tags"], cwd=str(ROOT), capture_output=True, text=True, timeout=60)

    # Historical pre-git tags (v1.0.0..v3.3.0) anchor on the earliest commit in this repo
    root_commit_proc = run_hidden(
        ["git", "rev-list", "--max-parents=0", "HEAD"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    fallback_commit = (root_commit_proc.stdout.strip().splitlines() or ["HEAD"])[0]

    for entry in entries:
        _ensure_local_tag(f"v{entry['version'].lstrip('v')}", fallback_commit)

    print(f"[*] Pushing all {len(entries)} tags to origin...")
    push_tags = run_hidden(
        ["git", "-c", extra_hdr, "push", "origin", "--tags"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if push_tags.returncode != 0:
        safe_err = push_tags.stderr.replace(token, "***").replace(basic, "***")
        print(f"[ERROR] git push --tags failed: {safe_err}")
        return 1

    # Create or PATCH every release with its exact CHANGELOG.md notes
    prev_ver: str | None = None
    for entry in entries:
        ver = entry["version"].lstrip("v")
        tag = f"v{ver}"
        is_latest = ver == latest_ver
        notes = _build_historical_notes(repo_full, entry, prev_ver)
        rel_status, rel_body = _gh_request(f"https://api.github.com/repos/{repo_full}/releases/tags/{tag}", token)
        if rel_status == 404:
            payload = {
                "tag_name": tag,
                "name": f"ERTech AegisShield {tag}",
                "body": notes,
                "draft": False,
                "prerelease": False,
                "make_latest": "true" if is_latest else "false",
            }
            c_status, c_body = _gh_request(
                f"https://api.github.com/repos/{repo_full}/releases",
                token,
                method="POST",
                data=json.dumps(payload).encode("utf-8"),
            )
            if c_status not in (200, 201):
                print(f"[ERROR] Create release {tag} failed HTTP {c_status}: {c_body.decode(errors='ignore')}")
                return 1
            print(f"    Created {tag} (notes={len(notes):,} chars, latest={is_latest})")
        elif rel_status == 200:
            rel_obj = json.loads(rel_body.decode("utf-8"))
            rid = rel_obj["id"]
            payload = {
                "name": f"ERTech AegisShield {tag}",
                "body": notes,
                "draft": False,
                "prerelease": False,
                "make_latest": "true" if is_latest else "false",
            }
            p_status, p_body = _gh_request(
                f"https://api.github.com/repos/{repo_full}/releases/{rid}",
                token,
                method="PATCH",
                data=json.dumps(payload).encode("utf-8"),
            )
            if p_status != 200:
                print(f"[ERROR] Update release {tag} failed HTTP {p_status}: {p_body.decode(errors='ignore')}")
                return 1
            assets_count = len(rel_obj.get("assets", []))
            print(f"    Updated {tag} (notes={len(notes):,} chars, assets={assets_count}, latest={is_latest})")
        else:
            print(f"[ERROR] Lookup release {tag} failed HTTP {rel_status}: {rel_body.decode(errors='ignore')}")
            return 1
        prev_ver = ver

    print("=" * 60)
    print(f"Synced {len(entries)} GitHub Releases (latest=v{latest_ver})")
    print(f"All Releases: https://github.com/{repo_full}/releases")
    print("=" * 60)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish or sync ERTech AegisShield GitHub Releases")
    parser.add_argument("--sync-all", action="store_true", help="Create/update all CHANGELOG.md tags & releases with real per-version notes")
    args = parser.parse_args()

    token = _read_github_token()
    if args.sync_all:
        return sync_all_releases(token)

    repo_full = config.GITHUB_REPO
    repo_name = repo_full.split("/")[-1]
    tag = f"v{config.APP_VERSION}"
    dist_dir = ROOT / "dist" / tag
    if not dist_dir.is_dir():
        print(f"[ERROR] Missing release dir {dist_dir}. Run scripts/build_release.py first.")
        return 1

    # 1. Ensure GitHub repository exists
    status, body = _gh_request(f"https://api.github.com/repos/{repo_full}", token)
    if status == 404:
        print(f"[*] Creating public repository {repo_full}...")
        payload = {
            "name": repo_name,
            "description": "Unified, zero-bloat Endpoint Security, GravityZone-class MDM, 7-Layer Anti-Ransomware, Web/DNS Shield (Pi-hole v6), IDS, Cross-VLAN Scanner & Autonomous AI Teams.",
            "homepage": "https://security.ertechlab.com",
            "private": False,
            "has_issues": True,
            "has_projects": True,
            "has_wiki": False,
        }
        status, body = _gh_request("https://api.github.com/user/repos", token, method="POST", data=json.dumps(payload).encode("utf-8"))
        if status not in (200, 201):
            print(f"[ERROR] Create repo failed HTTP {status}: {body.decode(errors='ignore')}")
            return 1
        print(f"    Created https://github.com/{repo_full}")
    elif status == 200:
        print(f"[*] Repository {repo_full} already exists.")
    else:
        print(f"[ERROR] Check repo failed HTTP {status}: {body.decode(errors='ignore')}")
        return 1

    # 2. Set topics
    topics = {
        "names": [
            "cybersecurity",
            "antivirus",
            "edr",
            "mdm",
            "ransomware-protection",
            "ids",
            "suricata",
            "clamav",
            "pihole",
            "dns-blocking",
            "vlan-scanner",
            "fastapi",
            "homelab",
            "python",
        ]
    }
    _gh_request(f"https://api.github.com/repos/{repo_full}/topics", token, method="PUT", data=json.dumps(topics).encode("utf-8"))

    # 3. Push main and tag using ephemeral HTTP Authorization header (never stored in .git/config)
    basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    extra_hdr = f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}"
    print(f"[*] Pushing main and {tag} to https://github.com/{repo_full}.git ...")
    push = run_hidden(
        ["git", "-c", extra_hdr, "push", "-u", "origin", "main", "--tags", "--force-with-lease"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if push.returncode != 0:
        # Retry simple push if remote has no branch yet (--force-with-lease works on new remotes too, fallback plain push)
        push = run_hidden(
            ["git", "-c", extra_hdr, "push", "-u", "origin", "main", tag],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
    if push.returncode != 0:
        safe_err = push.stderr.replace(token, "***").replace(basic, "***")
        print(f"[ERROR] git push failed: {safe_err}")
        return 1
    print(f"    Pushed main & tag {tag} OK.")

    # 4. Create or update GitHub Release for tag
    notes = (dist_dir / "RELEASE_NOTES.md").read_text(encoding="utf-8") if (dist_dir / "RELEASE_NOTES.md").exists() else ""
    rel_status, rel_body = _gh_request(f"https://api.github.com/repos/{repo_full}/releases/tags/{tag}", token)
    if rel_status == 404:
        print(f"[*] Creating GitHub Release {tag}...")
        rel_payload = {
            "tag_name": tag,
            "target_commitish": "main",
            "name": f"ERTech AegisShield {tag}",
            "body": notes,
            "draft": False,
            "prerelease": False,
            "make_latest": "true",
        }
        rel_status, rel_body = _gh_request(f"https://api.github.com/repos/{repo_full}/releases", token, method="POST", data=json.dumps(rel_payload).encode("utf-8"))
        if rel_status not in (200, 201):
            print(f"[ERROR] Create release failed HTTP {rel_status}: {rel_body.decode(errors='ignore')}")
            return 1
    elif rel_status == 200:
        existing_obj = json.loads(rel_body.decode("utf-8"))
        rel_payload = {
            "name": f"ERTech AegisShield {tag}",
            "body": notes,
            "draft": False,
            "prerelease": False,
            "make_latest": "true",
        }
        rel_status, rel_body = _gh_request(
            f"https://api.github.com/repos/{repo_full}/releases/{existing_obj['id']}",
            token,
            method="PATCH",
            data=json.dumps(rel_payload).encode("utf-8"),
        )
        if rel_status != 200:
            print(f"[ERROR] Update release failed HTTP {rel_status}: {rel_body.decode(errors='ignore')}")
            return 1
    else:
        print(f"[ERROR] Fetch release failed HTTP {rel_status}: {rel_body.decode(errors='ignore')}")
        return 1

    release_obj = json.loads(rel_body.decode("utf-8"))
    release_id = release_obj["id"]
    existing_assets = {a["name"]: a["id"] for a in release_obj.get("assets", [])}
    upload_base = release_obj["upload_url"].split("{", 1)[0]

    # 5. Upload every file in dist/v<APP_VERSION>/
    uploaded = 0
    for fp in sorted(dist_dir.iterdir()):
        if not fp.is_file():
            continue
        if fp.name in existing_assets:
            _gh_request(f"https://api.github.com/repos/{repo_full}/releases/assets/{existing_assets[fp.name]}", token, method="DELETE")
        ctype = mimetypes.guess_type(fp.name)[0] or "application/octet-stream"
        url = f"{upload_base}?name={urllib.parse.quote(fp.name)}"
        u_status, u_body = _gh_request(url, token, method="POST", data=fp.read_bytes(), content_type=ctype)
        if u_status not in (200, 201):
            print(f"[ERROR] Upload {fp.name} failed HTTP {u_status}: {u_body.decode(errors='ignore')}")
            return 1
        uploaded += 1
        print(f"    Uploaded {fp.name} ({fp.stat().st_size:,} bytes)")

    print("=" * 60)
    print(f"GitHub Repo:    https://github.com/{repo_full}")
    print(f"GitHub Release: https://github.com/{repo_full}/releases/tag/{tag}")
    print(f"Assets Count:   {uploaded} (release_id={release_id})")
    print("=" * 60)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
