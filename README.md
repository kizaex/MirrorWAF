**English** | [Русский](README.ru.md)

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

The result is `dist/MirrorWAF.exe` (~19 MB) with the stand inside; `--with-browser` adds
the Camoufox part.
