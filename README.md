# Frida-Patcher

`fridapatch.py` hardens stock Frida builds against in-app anti-Frida checks:

- **Android**: the `frida-server` ELF (`.xz` is fine).
- **iOS**: the `frida-server` `.deb` (rootless / rootful / roothide), the Frida
  Gadget, or a single server/agent Mach-O.

Every patch keeps the file length (no offset moves). The tool verifies its output
and prints the commands to install and drive it.

**Contents:** [Requirements](#requirements) · [Patch tiers](#patch-tiers) ·
[Options](#options) · [Fetching](#fetching---fetch) · [Android](#android) ·
[iOS](#ios) · [Changelog](#changelog)

## Requirements

Python 3.7+, standard library only. Optional: `adb` (`--push`), `zstd` (zstd
`.deb`s on Python < 3.14), `usbmuxd` (`--forward`), `frida-tools` on the host.
Use the same Frida version as your host `frida-tools`.

## Patch tiers

| Flag | Tier | Rewrites | Risk |
|------|------|----------|------|
| *(default)* | `safe` | `re.frida.server`, `frida-server`, `frida-agent`, `frida-helper`, `frida-gadget`, the bare `frida` prgname, `LIBFRIDA`/`libfrida`, thread names (`gmain`, `gdbus`, `gum-js-loop`, `pool-spawner`, `frida-main-loop`, `frida-eternal-agent`, `frida-generate-certificate`). Android adds `pool-frida`, `linjector`, `frida-inject`, `frida-portal`. iOS adds `pool-%d`, `gum-exception-server`, `frida-reclaim`, the agent dirs, `FridaGadget`, `frida-XXXXXX` and `.forced-by-frida` | none |
| `--patch-signatures` | `signature` | in-memory markers: `FridaScriptEngine`, `GumScript`, `GumInterceptor`, `frida/runtime/`, `frida-gum`; iOS also `FridaAnonymous` and the 17.x resident magic | none |
| `--patch-rpc` | `rpc` | `frida:rpc` | **hangs spawn** (below) |
| `--aggressive` | all + `frida` | bare `frida` leftovers, D-Bus names | **breaks** `frida.Error.*`, the JS global and stock clients |

**Recommended:** the default tier + `--patch-signatures --patch-port -s <seed> -p <port>`.

> ⚠️ **`--patch-rpc`** renames the tag in the agent only. Your host client still
> sends `frida:rpc`, so `-f` spawn hangs. Use it only if you also rename the tag
> in the host's `frida/core.py` (16.x) or `frida/__init__.py` (17.x) to the exact
> replacement the run prints (pin it with `--seed`).

```bash
# host side, after a --patch-rpc build: use the tag the run printed for frida:rpc
d=$(python3 -c "import frida, os; print(os.path.dirname(frida.__file__))")
sudo sed -i 's/"frida:rpc"/"<tag>"/g' $(grep -l 'frida:rpc' "$d"/*.py)
# undo: pip install --force-reinstall frida
```

## Options

| Option | Platform | Purpose |
|--------|----------|---------|
| `-o, --output` | both | output path (default: next to the input, `<input>-patched`; Gadget `<name>.dylib`) |
| `-n, --name` | both | on-device name (default `sysmon`); the Gadget's file name on iOS |
| `-p, --port` | both | control port 10000–65534 (default: random) |
| `-s, --seed` | both | reproducible build |
| `--patch-port` | both | move the hardcoded default port `27042` |
| `--keep TOKEN` | both | leave a token untouched (repeatable, e.g. `--keep gmain`) |
| `--max-port-sites N` / `--force` | both | refuse `--patch-port` above N hits (default 16) / do it anyway |
| `--check` | both | report only, write nothing |
| `--list-detections [android\|ios]` | both | print the check catalog |
| `--fetch VERSION --arch ARCH` | both | download the stock release asset |
| `--push` | Android | `adb push` and `chmod` the result |
| `--package PKG` | Android | app package used in the printed commands |
| `--patch-exports` | iOS server | rename the agent entrypoint `frida_agent_main` |
| `--quiet-agent [off\|handler-only]` | iOS server | agent starts without Gum's exceptor and exit monitor |
| `--quiet-tsm` / `--quiet-unwind` | iOS server | with `--quiet-agent`: also drop the thread-suspend / 17.x unwind hooks |
| `--listen-unix` | iOS `.deb` | root-only unix socket instead of a TCP port |
| `--token [T]` / `--ws-origin [O]` | iOS | listener auth token / required `Origin` (random if no value) |
| `--forward LPORT[:RPORT]` | iOS | TCP forward to the USB device (built-in `iproxy`) |

Optional-value flags (`--quiet-agent`, `--token`, `--ws-origin`) read the next
argument as their value: put the input first or write `--token=abc`.

## Fetching (`--fetch`)

```bash
./fridapatch.py --fetch <version> --arch <arch> [patch flags...]
```

| `--arch` | Release asset |
|---|---|
| `arm`, `arm64`, `x86`, `x86_64` | `frida-server-<v>-android-<arch>.xz` |
| `ios-rootless` | `frida_<v>_iphoneos-arm64.deb` (`/var/jb`: Dopamine, palera1n rootless) |
| `ios-rootful` | `frida_<v>_iphoneos-arm.deb` (`/`: checkra1n, unc0ver, palera1n rootful) |
| `ios-roothide` | `frida_<v>_iphoneos-arm64e.deb` (17.x+) |
| `ios-gadget` | `frida-gadget-<v>-ios-universal.dylib.gz` |

## Android

### Patch

```bash
# Recommended, from a local file or downloaded (match your host frida-tools version)
./fridapatch.py frida-server-16.6.1-android-arm64.xz \
    -o sysmon -s 1337 -p 41337 --patch-port --patch-signatures
./fridapatch.py --fetch 16.6.1 --arch arm64 \
    -o sysmon -s 1337 -p 41337 --patch-port --patch-signatures

# Default safe tier only (move the port at run time with -l)
./fridapatch.py frida-server-16.6.1-android-arm64.xz -o sysmon

# Patch and adb push in one step
./fridapatch.py frida-server-16.6.1-android-arm64.xz -o sysmon -s 1337 --patch-port --push

# Leave one token as stock
./fridapatch.py frida-server-16.6.1-android-arm64.xz -o sysmon --keep gmain

# Report only / the Android check catalog
./fridapatch.py frida-server-16.6.1-android-arm64.xz --check
./fridapatch.py --list-detections
```

### Run on the device

```bash
adb push sysmon /data/local/tmp/sysmon                              # not needed after --push
adb shell "su -c 'chmod 755 /data/local/tmp/sysmon'"

adb shell "su -c '/data/local/tmp/sysmon -D'"                        # --patch-port: port compiled in
adb shell "su -c '/data/local/tmp/sysmon -l 127.0.0.1:41337 -D'"     # without --patch-port

adb forward tcp:41337 tcp:41337
frida-ps -H 127.0.0.1:41337                                          # all processes
frida-ps -H 127.0.0.1:41337 -a                                       # running apps
frida-ps -H 127.0.0.1:41337 -ai                                      # installed apps (package names for -f)
frida -H 127.0.0.1:41337 -f com.example.app -l bypass.js
```

### How it works

- Renames the tier strings, which beats the maps, thread-name, file, process and
  unix-socket scans. The bare `frida` prgname is renamed too, so no `pool-frida`
  thread shows up in the target (verified on Android 14, arm64).
- **Spawn keeps working:** frida-server embeds one agent `.so` per arch. Renaming
  strings inside their symbol tables breaks spawn (`frida-ps` works, `-f` crashes
  with signal 11). The tool skips symbol, hash, relocation and code sections in
  the server and every agent, and still renames the agents' data strings.
- **Port patching** matches the exact instruction per arch (ARM64 `movz/movk`,
  ARM Thumb-2/A32 `MOVW`, x86 `mov r32, imm32`) in the server's own code only,
  never data or agent code. `-l` is dropped only if an instruction was really
  rewritten.
- **Can't be renamed:** `frida_agent_main`, `gum_*` and the
  `libfrida-agent-raw.so` SONAME. Use a source-built server
  ([strongR-frida-server](https://github.com/hzzheyang/strongR-frida-server),
  [phantom-frida](https://github.com/TheQmaks/phantom-frida)) or hook
  `dl_iterate_phdr` / `dlopen`.
- **Needs a Frida-side hook instead:** port sweep, anonymous exec mappings,
  export scans, `TracerPid`, inline-hook / CRC checks, timing checks, and root
  detection (RootBeer, jail-monkey, Play Integrity).

## iOS

Inputs are auto-detected: `.deb`, thin/FAT Mach-O, or a `.gz`/`.xz` Gadget.

### Patch

```bash
# .deb, recommended (--arch ios-rootful / ios-roothide for the other jailbreaks)
./fridapatch.py --fetch 17.32.1 --arch ios-rootless \
    -o sysmon.deb -s 1337 -p 41337 --patch-port --patch-signatures --patch-exports

# .deb, most hidden: no hooks the app can see, no TCP port, token required
./fridapatch.py frida_17.32.1_iphoneos-arm64.deb -o sysmon.deb -s 1337 \
    --patch-signatures --patch-exports --quiet-agent --listen-unix --token=<T>

# .deb over TCP with an Origin check and a token (no root SSH key needed)
./fridapatch.py frida_17.32.1_iphoneos-arm64.deb -o sysmon.deb -s 1337 -p 41337 \
    --patch-port --patch-signatures --patch-exports --quiet-agent --ws-origin=<O> --token=<T>

# Gadget: neutral file name, port compiled in
./fridapatch.py --fetch 17.32.1 --arch ios-gadget -n libsysinfo \
    -s 1337 -p 45678 --patch-port --patch-signatures

# Report only / the iOS check catalog
./fridapatch.py frida_17.32.1_iphoneos-arm64.deb --check
./fridapatch.py --list-detections ios
```

### Install and run the `.deb`

The tool prints these lines with the real label, port and socket path filled in.

```bash
./fridapatch.py --forward 2222:22 &                  # SSH over USB (or: iproxy 2222 22)
scp -P 2222 sysmon.deb mobile@127.0.0.1:/var/mobile/Documents/
ssh -p 2222 mobile@127.0.0.1
  sudo dpkg -r re.frida.server re.frida.server64     # stock still answers on 27042; also remove an older fridapatch build
  sudo dpkg -i /var/mobile/Documents/sysmon.deb
  launchctl list | grep <label> || sudo launchctl load /var/jb/Library/LaunchDaemons/<label>.plist

# TCP build: forward the port and attach (17.x: open the app first)
./fridapatch.py --forward 41337 &
frida-ps -H 127.0.0.1:41337                          # all processes
frida-ps -H 127.0.0.1:41337 -a                       # running apps
frida-ps -H 127.0.0.1:41337 -ai                      # installed apps (bundle ids for -f)
frida -H 127.0.0.1:41337 -n <AppName> -l bypass.js
# with --ws-origin / --token, add: --origin <O> --token <T>

# --listen-unix build: tunnel the socket as root
ssh -N -o ExitOnForwardFailure=yes -p 2222 -L 127.0.0.1:27042:<socket> root@127.0.0.1 &
frida-ps -H 127.0.0.1:27042 --token <T>              # all processes
frida-ps -H 127.0.0.1:27042 --token <T> -a           # running apps
frida-ps -H 127.0.0.1:27042 --token <T> -ai          # installed apps (bundle ids for -f)
```

`--listen-unix` needs a root SSH key once (rootless; on rootful use `/var/root`):

```bash
cat ~/.ssh/id_ed25519.pub | ssh -p 2222 mobile@127.0.0.1 'sudo mkdir -m 700 -p /var/jb/var/root/.ssh &&
  sudo tee -a /var/jb/var/root/.ssh/authorized_keys >/dev/null && sudo chmod 600 /var/jb/var/root/.ssh/authorized_keys'
```

### Install and run the Gadget

```bash
# Jailbroken, no re-signing: tweak-inject it into one app
echo '{"interaction": {"type": "listen", "address": "127.0.0.1", "port": 45678, "on_load": "resume"}}' > libsysinfo.config
echo '{ Filter = { Bundles = ( "<bundle.id>" ); }; }' > libsysinfo.plist
scp -P 2222 libsysinfo.dylib libsysinfo.config libsysinfo.plist mobile@127.0.0.1:/var/mobile/Documents/
ssh -p 2222 mobile@127.0.0.1
  sudo cp /var/mobile/Documents/libsysinfo.* /var/jb/usr/lib/TweakInject/
  sudo jbctl trustcache add <cdhash-arm64>           # both CDHashes are printed by the tool
  sudo jbctl trustcache add <cdhash-arm64e>

# Or in a re-signed IPA: put libsysinfo.dylib + libsysinfo.config in
# Payload/<App>.app/Frameworks/, add a load command for it, re-sign

# open the app, then connect
./fridapatch.py --forward 45678 &
frida -H 127.0.0.1:45678 -n Gadget -l bypass.js
```

### How it works

**The `.deb`:**
- **Strings:** rewritten in the server and agent (FAT arm64 + arm64e), outside
  load commands, code, pointers, `__LINKEDIT` and the signature.
- **Paths:** the server, the agent dir and the dylib are renamed consistently. The
  tool refuses to write a package whose server can't find its agent.
- **Package identity:** the LaunchDaemon plist, label, scripts and control file
  are renamed, so `access()` on the stock paths or the dpkg list finds nothing.
- **`--patch-port`** rewrites `movz w<n>, #27042` in every slice.
- **`--patch-exports`** renames `frida_agent_main` in the agent and the server
  together.
- **Signature:** re-hashed in place (no `ldid`). The jailbreak trusts the new
  CDHash.
- **Reproducible:** a seeded build gives the same bytes every time.

**The Gadget:**
- Name the file neutrally with `-n`: dyld reports the file path.
- Its developer signature is converted to ad-hoc, so it needs the trustcache
  lines above (Dopamine doesn't auto-trust tweak dylibs) or a re-signed IPA.
- Keep `"on_load": "resume"` for tweak injection. With `"wait"`, iOS kills the
  app after 20 s.

**Extra hardening:**
- **`--quiet-agent`** removes Gum's hooks on `exit`/`_exit`/`abort`/`signal`/
  `sigaction`, its crash-signal handlers and the 17.x exception ports.
  - `--quiet-tsm` also removes the `task_threads` hooks; Frida's renamed threads
    then become visible.
  - `--quiet-unwind` removes the 17.x unwind hook.
  - Cost: a bad memory read in your script crashes the app instead of throwing.
- **`--listen-unix`**: no TCP port at all; the socket is root-only.
- **`--ws-origin` / `--token`**: a wrong `Origin` gets `403`, and the token stops
  other local processes from driving the server. A port sweep still sees an HTTP
  listener, so prefer `--listen-unix`.
- **Always on:** the `.forced-by-frida` crash-log suffix and libsoup's error
  pages are renamed. With `--patch-signatures`, `FridaAnonymous` and the 17.x
  resident magic (which stays in the app after detach) are renamed too.
### Verified on device

iPhone XR, iOS 15.0.2, Dopamine 2.x rootless, Frida 17.32.1. Measured from
inside a test app.

| Check | Stock `.deb` | `--patch-port --patch-signatures --patch-rpc --patch-exports` |
|---|---|---|
| connect 127.0.0.1:27042 | open | closed |
| memory markers (`frida-agent`, `FridaScriptEngine`, `frida:rpc`, `frida_agent_main`, …) | 12 token families | none |
| thread names | `gmain gdbus gum-js-loop pool-spawner …` | all random |
| files visible to the app (server, agent dir, plist, dpkg list) | 4 | 0 |
| scripts and RPC | work | work (RPC needs the host patch) |

| Hooks the app can see | Stock | `--quiet-agent` | `+ --quiet-tsm` |
|---|---|---|---|
| hooked libsystem functions | 9 | 4 | 1 (`_dyld_find_unwind_sections`) |
| crash-signal handlers owned by Frida | yes | no | no |
| thread exception ports | yes | no | no |
| Frida threads seen by `task_threads()` | hidden | hidden | visible (renamed) |

With `--listen-unix`, an in-app port sweep finds no Frida listener, and the app's
own `connect()` to the socket gets `EACCES`.

### Real apps with anti-Frida checks

Each app's own verdict, with stock frida-server unloaded during the Gadget runs.
Hardened server = `--patch-port --patch-signatures --patch-rpc --patch-exports
--quiet-agent --ws-origin --token`. Patched Gadget = `-n libsysinfo --patch-port
--patch-signatures`.

| App (check) | Stock server | Hardened server | Stock Gadget (`FridaGadget.dylib`) | Patched Gadget |
|---|---|---|---|---|
| [NVISO Playground](https://github.com/NVISOsecurity/frida-ios-playground) 4.01 (port 27042) | detected | not detected | detected | not detected |
| Playground 4.03 (`FridaGadget` in a dyld path) | not detected | not detected | detected | not detected |
| [shy](https://github.com/dipa96/shy) (IOSSecuritySuite) | detected | not detected | detected | not detected |

Jailbreak detection (e.g. `amIJailbroken`) is out of scope and needs its own
bypass.

### Limits

- **Can't be patched:** the agent's ~29 MB of anonymous r-x memory, the 17.x dyld
  `decDlRefCount` hook, and hooks your own script adds.
- **Attaching:** 16.x servers time out on current Dopamine 2.x. With 17.x, launch
  the app first (`uiopen --bundleid <id>`), then attach.

## Changelog

### 2026-12-21
- README reorganised into Android and iOS sections and shortened.

### 2026-12-20: review fixes
- Gadget: the stale developer signature is converted to ad-hoc.
- `.deb` builds are byte-reproducible.
- A port counts as compiled in only if every slice was rewritten. `--patch-port`
  never moves the port onto one detectors probe (27042/27043/27052).
- Writes are atomic and land next to the input; Ctrl-C exits 130 with no partial
  file.
- Truncated Mach-O / FAT / `.gz` / `.xz` inputs are rejected; `-n` is validated.
- `--patch-exports` aborts on a server slice without the entrypoint. `--forward`
  validates ports and no longer hangs. `--fetch` re-downloads an oversized `.part`.
- Wrong-platform flags are usage errors (exit 2). `--keep` accepts printed names
  and rejects unknown ones. `--push` fails cleanly without `adb`.
- Re-signing handles stale CodeDirectories that overlap the signature.
- Shared Android/iOS helpers; dead code removed.

### 2026-12-20: iOS, device-verified
- `.forced-by-frida` crash-log suffix renamed.
- `--quiet-agent`, `--quiet-tsm`, `--listen-unix`, `--ws-origin` / `--token`
  verified on device.
- Validated against NVISO Playground and shy.

### 2026-12-19: iOS support
- `.deb` (rootless / rootful / roothide), Mach-O server/agent and Gadget, with
  in-place re-signing, `.deb` repacking and per-slice port patching.
- New flags: `--patch-exports`, `--forward`, `--list-detections ios`, the iOS
  `--arch` values, `--quiet-agent` / `--quiet-tsm` / `--quiet-unwind`,
  `--listen-unix`, `--token`, `--ws-origin`.
- Renamed: libsoup error pages, `frida-XXXXXX`, `FridaAnonymous`, the resident
  magic, `pool-%d`.

### 2026-11-21: safety guards
- `--aggressive` can no longer break spawn or soft-reboot the device (the V8
  snapshot, `frida_agent_main` and the zymbiote payload are never touched).
- Removed the cluster-port pass (frida-server never binds one). Random ports
  avoid 27042/27043/27052.
- Fixed the printed run command, `--push` quoting and the agent extent
  calculation.

### 2026-11-15: correctness + ARM
- `-l` is dropped only when a port instruction was really rewritten, and agents
  are excluded from the port scan.
- ARM `--patch-port` covers Thumb-2.
- `gmain` / `gdbus` are null-bounded. The coverage report is per token.
  `--check` returns an exit code.

### 2026-08-11
- Safe tier adds `frida-main-loop`, `frida-eternal-agent`,
  `frida-generate-certificate`. `--patch-signatures` adds `GumInterceptor`.
- New catalog entries: `code-integrity-crc`, `exec-page-perms`,
  `named-pipe-fd-scan`, `timing-hook-check`.
- `--patch-port` no longer prints a redundant `-l`. Default ports trigger a
  warning. The port range is 10000–65534.
