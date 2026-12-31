"""Shared allowlist for authorized Bitcoin & cryptocurrency miners (zero-ransomware-regression)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

# Recognized legitimate Bitcoin & CPU/GPU miner executables (lowercase)
AUTHORIZED_MINER_PROCESSES: frozenset[str] = frozenset(
    {
        "srbminer-multi.exe",
        "srbminer-multi",
        "unmineable.exe",
        "unmineable-miner-mfi.exe",
        "unmineable-miner.exe",
        "xmrig.exe",
        "xmrig",
        "cgminer.exe",
        "cgminer",
        "bfgminer.exe",
        "bfgminer",
        "cpuminer.exe",
        "cpuminer-avx2.exe",
        "cpuminer-opt.exe",
        "cpuminer-sse2.exe",
        "minerd.exe",
        "minerd",
        "t-rex.exe",
        "t-rex",
        "lolminer.exe",
        "lolminer",
        "nbminer.exe",
        "nbminer",
        "gminer.exe",
        "miner.exe",
        "phoenixminer.exe",
        "phoenixminer",
        "teamredminer.exe",
        "teamredminer",
        "bzminer.exe",
        "bzminer",
        "rigel.exe",
        "rigel",
        "onezerominer.exe",
        "nanominer.exe",
        "nanominer",
        "wildrig.exe",
        "claymore.exe",
        "ethminer.exe",
        "ccminer.exe",
        "nicehash.exe",
        "nhm.exe",
        "nicehashminer.exe",
        "excavator.exe",
        "kryptex.exe",
        "cudominer.exe",
        "bitcoind.exe",
        "bitcoind",
        "bitcoin-qt.exe",
        "bitcoin-qt",
        "ckpool",
        "braiins-os",
        "electrum.exe",
        "sparrow.exe",
    }
)

# Path tokens identifying authorized Bitcoin / mining installations
AUTHORIZED_MINER_PATH_KEYWORDS: tuple[str, ...] = (
    "unmineable",
    "unminer-files",
    "srbminer",
    "xmrig",
    "nicehash",
    "cgminer",
    "bfgminer",
    "cpuminer",
    "lolminer",
    "nbminer",
    "gminer",
    "t-rex",
    "bzminer",
    "rigel",
    "teamredminer",
    "phoenixminer",
    "nanominer",
    "kryptex",
    "cudominer",
    "bitcoin",
    "btcminer",
    "btc-miner",
    "miners",
    "mining",
)

# Trusted Bitcoin & mining pool domains protected from automated NoCoin/blocklist scraping
AUTHORIZED_MINING_DOMAINS: frozenset[str] = frozenset(
    {
        "unmineable.com",
        "nicehash.com",
        "braiins.com",
        "slushpool.com",
        "f2pool.com",
        "foundryusapool.com",
        "antpool.com",
        "viabtc.com",
        "luxor.tech",
        "ckpool.org",
        "ocean.xyz",
        "btc.com",
        "bitcoin.org",
        "bitcoincore.org",
        "kryptex.com",
        "2miners.com",
        "herominers.com",
        "hiveon.com",
        "miningpoolhub.com",
        "prohashing.com",
        "zergpool.com",
        "zpool.ca",
        "woolypooly.com",
        "nanopool.org",
        "mempool.space",
        "blockchain.com",
        "coinbase.com",
        "kraken.com",
    }
)


def _norm_path(p: str | Path | None) -> str:
    return str(p or "").replace("\\", "/").strip().lower()


def is_path_excluded(file_path: str | Path | None, excluded_paths: Iterable[str] | None = None) -> bool:
    """Return True if file_path matches any user/policy excluded path prefix or substring."""
    norm = _norm_path(file_path)
    if not norm or not excluded_paths:
        return False
    for raw in excluded_paths:
        ex = _norm_path(raw).rstrip("/")
        if not ex:
            continue
        if norm == ex or norm.startswith(ex + "/") or ex in norm:
            return True
    return False


def is_authorized_miner_path(file_path: str | Path | None, excluded_paths: Iterable[str] | None = None) -> bool:
    """Return True if a path belongs to an authorized Bitcoin/crypto miner or policy exclusion."""
    if not file_path:
        return False
    if is_path_excluded(file_path, excluded_paths):
        return True
    norm = _norm_path(file_path)
    name = norm.rsplit("/", 1)[-1]
    if name in AUTHORIZED_MINER_PROCESSES:
        return True
    parts = [seg for seg in norm.split("/") if seg]
    for seg in parts:
        for kw in AUTHORIZED_MINER_PATH_KEYWORDS:
            if kw in seg:
                return True
    return False


def is_authorized_miner_process(
    proc_name: str | None,
    exe_path: str | Path | None = "",
    cmdline: str | None = "",
    excluded_paths: Iterable[str] | None = None,
) -> bool:
    """Return True if a running process matches an authorized Bitcoin/crypto miner."""
    pname = (proc_name or "").strip().lower()
    if pname in AUTHORIZED_MINER_PROCESSES:
        return True
    if exe_path and is_authorized_miner_path(exe_path, excluded_paths):
        return True
    cmd_l = (cmdline or "").replace("\\", "/").lower()
    if cmd_l:
        if any(m in cmd_l for m in AUTHORIZED_MINER_PROCESSES):
            return True
        if any(kw in cmd_l for kw in ("unmineable", "unminer-files", "srbminer", "nicehash", "braiins", "ckpool", "f2pool", "ocean.xyz")):
            return True
        if excluded_paths and is_path_excluded(cmd_l, excluded_paths):
            return True
    return False


def is_miner_or_entropy_rule(rule_id: str = "", category: str = "", title: str = "") -> bool:
    """Return True for cryptominer or high-entropy heuristic alerts (never real ransomware/malware)."""
    rid = (rule_id or "").strip().upper()
    cat = (category or "").strip().lower()
    ttl = (title or "").strip().lower()
    if rid == "MINER-STRATUM" or rid.startswith("SIG-MINER-") or rid == "HEUR-HIGH-ENTROPY":
        return True
    if cat in ("cryptominer", "packed_executable"):
        return True
    if any(tok in ttl for tok in ("crypto-miner", "cryptocurrency miner", "xmrig / cryptonight", "stratum pool config")):
        return True
    return False
