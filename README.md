**English** | [Русский](README.ru.md)

<p align="center">
  <img src="static/art-app.png" width="320" alt="MirrorWAF emblem — the mark the console prints">
</p>

<p align="center">
  <a href="https://github.com/kizaex/MirrorWAF/releases/latest"><img src="https://img.shields.io/github/v/release/kizaex/MirrorWAF?label=release&color=2f81f7" alt="latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3fb950" alt="license: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab" alt="python 3.11+">
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-6e7681" alt="platform: Windows 10/11 x64">
  <a href="https://github.com/kizaex/MirrorWAF/releases"><img src="https://img.shields.io/github/downloads/kizaex/MirrorWAF/total?label=downloads" alt="downloads"></a>
</p>

# MirrorWAF — a self-contained orchestrator for the mirror self-audit stand

One script, one console interface. It takes a subscription link, brings up its own Xray
tunnel, and then runs one of three scenarios:

```
MirrorWAF: subscription -> Xray -> Cloudflare check -> one of three scenarios
Camoufox -> SOCKS5 127.0.0.1:10808 -> Xray node -> Cloudflare -> stand
```

- **Mirror** — a closed-loop test: the headless browser reports what *it* sees (timezone,
  language, screen, WebRTC, canvas, WebGL), our own probes report what the *node* looks
  like (exit IP, reputation, WAF, DNS), and both are printed as one
  «fact / reference / status» table. Anything red can be fixed from the menu, or the
  problem is handed back to you for an informed choice of node.
- **Sterile browser** — Camoufox at 1920×1080 straight to `pixelscan.net` (or your own URL)
  on the cleanest node: get to work, not to diagnostics.
- **System-wide VPN** — the whole of Windows through Xray, proxy settings restored on exit.

Everything runs on one Windows machine. Camoufox, Xray and the stand are local; nothing
leaves the box except the traffic itself.

## Download

[**MirrorWAF.exe v1.0.0 — Windows x64**](https://github.com/kizaex/MirrorWAF/releases/download/v1.0.0/MirrorWAF.exe)
— 80 980 770 bytes, one file, built with `--with-browser` (the Camoufox part is inside).

```
sha256  a470fed5b59489f9afd954cef4a1170b3178c852c7ad7819fbae1ddd7e6bc46b
```

The binary is not code-signed, so the first launch meets SmartScreen — «Windows protected
your PC» → *More info* → *Run anyway*; or clear the mark in advance with
`powershell -c "Unblock-File .\MirrorWAF.exe"`. It unpacks itself into `%TEMP%`; if that path
is not writable, pass `--runtime-tmpdir D:\MirrorWAF\tmp`. Building it yourself — see
[Build a single .exe](#build-a-single-exe).

## Requirements

- Windows 10/11 x64 (the process registry and the system-proxy switch use Win32 APIs);
- Python 3.11+ (3.12 is what the project is developed on) and [uv](https://docs.astral.sh/uv/);
- a VLESS subscription: a direct `https://panel/sub/...` link, a `v2raytun://crypt/...`
  link, or a `happ://crypt3/...` link with the matching key in `crypt_keys.json`;
- optional: Camoufox for the browser scenarios (`uv sync --extra browser` +
  `uv run python -m camoufox fetch`).

## Install

```bat
uv sync
uv run python orchestrator.py
```

## Quick start

```bat
:: interactive: menu of three scenarios, node table, then everything else
uv run python orchestrator.py

:: one run, no questions (subscription link is remembered)
uv run python orchestrator.py --link "happ://crypt3/..." --auto

:: a specific scenario
uv run python orchestrator.py --mode mirror
uv run python orchestrator.py --mode browser --url https://pixelscan.net
uv run python orchestrator.py --mode system
```

The link is remembered in `.runtime/state.json`, so the next launch asks nothing.

## Nodes: the table comes before the tunnel

The script never silently connects to “the first node”:

- with a subscription larger than ten nodes it asks for the scan scope — all nodes,
  the first ten (fast, Enter), or no scoring at all (a ping table);
- then it prints the sorted table — cleanest first, then risk, then latency — and waits
  for a number. **Enter picks the cleanest and fastest node**;
- `R` in that prompt re-measures the subscription on the spot.

Columns: `#`, node, `IP · ASN`, `risk`, `reputation`, `WAF`, `ms`, and a `✔` for the
selected row. Node names arrive with flag emoji (`🇳🇱 Amsterdam`); the console prints them
as country codes (`[NL] Amsterdam`) because Windows terminals cannot render regional
indicators. Subscription banner rows — `⬇️ Servers ⬇️`, `Subscription`, `0.0.0.0`,
`127.0.0.1`, port `1` and the like — are dropped before the table, with a one-line note
that says how many were filtered.

Measurements are cached for **30 minutes** in `.runtime/nodes.json`, keyed by node, and
every table prints how old the measurement is (`measured: 12 min ago (cache kept 30 min)`).
Without a fresh cache the nodes are measured in parallel, four at a time, each on its own
temporary port: exit IP, ASN and hosting flags, reputation across several providers,
WAF verdict and TCP latency.

## The Mirror table and the fix policy

The X-ray table has two blocks. The first is what the browser saw; the second is what our
probes saw through the node. Statuses are `OK`, `WARN`, `ERROR`, `FIXED`, `info`,
`no data`. `FIXED` is only printed after a control measurement — the orchestrator remembers
the raw first value and turns a row green only when the new value really differs.

After the table there is a five-item menu:

```
1  fix: environment and config automatically, node by choosing from the table
2  open the browser (Camoufox) on this node
3  repeat the Mirror measurement
4  change node or profile
5  exit: kill processes and restore the network
```

Item **1** splits the red rows by culprit:

- **configuration and browser** problems — system proxy, DNS cache, WebRTC leaks, canvas
  noise, timezone, language, fractional screen — are fixed automatically, up to four
  attempts;
- **node** problems — dirty exit IP, fraud score, WAF block — are not “fixed” by swapping
  servers blindly. The full subscription table is printed, you pick a number, the node is
  raised, a control Cloudflare probe checks the exit, and the Mirror is re-measured on it.

`--auto` takes the same path without questions, but it never swaps the node on its own:
it prints the reason and exits with code 0 — pass `--node N` to pin a server.

## Language — `--lang en|ru`

Resolution order: `--lang` beats the saved choice, the saved choice beats the system
locale. A Russian locale means `ru`, anything else means `en`. The choice is stored in
`.runtime/state.json` (`lang`) and can be switched from the start menu, item **4 — lang**.

The language is applied at output: header, menus, node and X-ray tables, the fix menu and
the main errors come out in the selected language. Deep diagnostic lines stay in Russian —
that is the development language — and the translation catalogue (`TRANSLATIONS` in
`orchestrator.py`) grows without touching the call sites.

## Flags

```bat
uv run python orchestrator.py --link "happ://crypt3/..." --auto
uv run python orchestrator.py --mode mirror --deep
uv run python orchestrator.py --profile work --profile-menu
uv run python orchestrator.py --node 9
uv run python orchestrator.py --hwid 7f3c9a1e2b...
uv run python orchestrator.py --lang en
uv run python orchestrator.py --score --auto
uv run python orchestrator.py --system-proxy --http-port 20809
uv run python orchestrator.py --no-stand
uv run python orchestrator.py --keep
uv run python orchestrator.py --stop
```

`--help` lists every flag (the flag descriptions themselves are in Russian).

## Files

| path | what it is |
|---|---|
| `orchestrator.py` | the whole CLI: subscription, nodes, Xray, Camoufox, X-ray table, menu |
| `server.py`, `static/` | the local stand (FastAPI + one HTML page) |
| `smoke_camoufox.py` | isolated smoke test for Camoufox launch parameters |
| `build.py` | packs the project into `dist/MirrorWAF.exe` |
| `crypt_keys.json` | RSA keys that open `v2raytun://crypt/` and `happ://crypt3/` links — the published client keys, not a project secret |
| `tools/bake_art.py` | bakes the console emblem: `static/art-src.jpg` → `static/art.bin` |
| `.runtime/state.json` | remembered link, HWID, language, proxy backup |

## Limits

- the TCP/IP stack of the exit node and the TLS fingerprint of httpx probes are not
  client-side properties: the table says so instead of pretending to fix them;
- AdsPower is optional and off by default;
- Camoufox is pinned to a Firefox build that may already look like a beta to a strict
  fingerprint check — that is the package’s pin, not a bug in this script.

## Build a single .exe

```bat
uv run python build.py
```

The result is `dist/MirrorWAF.exe` (~19 MB, the stand inside); `--with-browser` adds
the Camoufox part (~77 MB — that is what the v1.0.0 release ships).
