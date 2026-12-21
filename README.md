# Frida-Patcher

`fridapatch.py` — harden a stock `frida-server` binary against in-APK anti-Frida
detection, and (since 2026-12) the iOS `frida-server` **.deb** and **Frida Gadget**
against in-app checks on iOS (see [iOS](#ios)). Every patch is
**length-preserving**: no ELF / Mach-O offset ever moves, so the binary stays
valid without relocating a single header.

## What it does

Takes a stock `frida-server` release binary (optionally still `.xz`) and:

- Rewrites every string an app can fingerprint (agent filename, temp dir, thread
  names, in-memory markers, injector socket name, …) using replacements that
  preserve **length and character class** — identifiers stay identifiers,
  filenames stay filenames.
- Renames the bare `frida` **prgname** too, so the runtime-assembled `pool-frida`
  worker thread (`GLib pool-%s`) no longer appears in the target — the one
  thread-name that isn't a literal in the binary.
- Optionally moves the hardcoded default port in `.text` (`--patch-port`), or
  leaves it and relies on the runtime `-l` flag.
- Runs a verification pass (size unchanged, ELF still parses, no residual tokens)
  and prints the exact commands to push and drive the patched server.

## Usage

```bash
# Default safe patch, output named "sysmon"
./fridapatch.py frida-server-16.1.10-android-arm64.xz -o sysmon

# Download the stock server for a version + arch, then patch it
./fridapatch.py --fetch 16.6.1 --arch x86_64 -o sysmon --patch-port

# Scan and report only, write nothing
./fridapatch.py frida-server-16.1.10-android-arm64 --check

# Print the anti-Frida detection catalog and exit
./fridapatch.py --list-detections

# Reproducible build + rewrite hardcoded port + push over adb
./fridapatch.py fs -o sysmon -s 1337 --patch-port --push
```

Run `chmod +x fridapatch.py` first if you want to invoke it directly.

## Recommended flags

For almost every engagement, this is the combination you want — maximum
de-fingerprinting with **zero** breakage to spawn or your scripts:

```bash
# from a local file
./fridapatch.py frida-server-16.6.1-android-x86_64.xz \
    -o sysmon -s 1337 -p 41337 --patch-port --patch-signatures

# or let it download the matching build (version must equal your host frida-tools)
./fridapatch.py --fetch 16.6.1 --arch x86_64 \
    -o sysmon -s 1337 -p 41337 --patch-port --patch-signatures
```

Why these:

| Flag | Why it's recommended |
|------|----------------------|
| *(default `safe` tier)* | always on — renames the agent filename, temp dir, thread names (incl. the `pool-frida` prgname), injector socket, etc. This is what beats `proc-maps-scan`, `thread-name-scan`, `file-artifact-scan`, `process-scan`, `unix-socket-scan`. |
| `--patch-signatures` | safe — strips the in-memory agent markers (`FridaScriptEngine`, `GumScript`, `GumInterceptor`, `frida-gum`, `frida/runtime/`; on iOS also `FridaAnonymous` and the 17.x resident magic). Never crosses the wire, so nothing breaks. |
| `--patch-port` | safe — moves the hardcoded control port `27042` off the default (opcode-anchored, per-arch). Beats `default-port-probe` with no `-l` needed. (There is no cluster pass — frida-server never binds a cluster listener; see the changelog.) |
| `-s <seed>` | reproducible build (same input + seed = same output). |
| `-p <port>` | pin the control port (5 digits, `10000-65534`); omit for a random one. |
| `-n <name>` | on-device filename to push as (default `sysmon`); also helps `process-scan`. On iOS it also names the `.deb` server path and the Gadget file. |

**Do NOT use unless you know exactly why:**

| Flag | Reason to avoid |
|------|-----------------|
| `--patch-rpc` | **hangs `-f` spawn** unless you also patch the host `frida/core.py` to the same tag (see the ⚠️ note under *Patch tiers*). |
| `--aggressive` | rewrites bare `frida` → breaks `frida.Error.*` and the Frida JS global your scripts call. |

> `--patch-agent-symbol` was **removed** — renaming the agent's exported symbol
> can't be done by binary patching (needs a source rebuild). See the note under
> *Patch tiers*.

If a target still detects Frida after this, it's using a **runtime/behavioural**
check (anon exec pages, D-Bus port-sweep, ptrace, inline-hook/CRC) — those need a
Frida-side hook, not a server patch. Run `--list-detections` for the full map.

## Fetching the server (`--fetch`)

Instead of a local file you can have the tool download the stock server straight
from GitHub releases — you name the version and the arch (no auto-detection):

```bash
./fridapatch.py --fetch <version> --arch <arm|arm64|x86|x86_64> [patch flags...]
```

- `--fetch <version>` — a frida release tag, e.g. `16.6.1`. **Match your host's
  `frida` / `frida-tools` version**: a frida-server only talks to a client of the
  same version.
- `--arch` — one of `arm`, `arm64`, `x86`, `x86_64` (the four android
  frida-server builds; `arm` = 32-bit armeabi-v7a, `arm64` = aarch64), or one of
  the iOS targets `ios-rootless`, `ios-rootful`, `ios-roothide`, `ios-gadget`
  (see the table in [iOS](#ios)). Required with `--fetch`.

An Android download is verified to actually be an ELF of the requested arch
before patching; an iOS one must parse as a `.deb` or Mach-O. Uses only the Python standard library (`urllib`) — no extra installs.

It streams into `<asset>.part` (e.g. `….xz.part`, `….deb.part`) with a progress
line and renames only when the byte count matches the release asset, so an
interrupted run never leaves a truncated file behind. Re-running the same command resumes the `.part` (HTTP
Range), and an already-complete download is reused instead of fetched again.
GitHub's release CDN can throttle a single connection to tens of KB/s; if it
crawls, fetch with parallel connections and pass the file instead:

```bash
axel -n 10 https://github.com/frida/frida/releases/download/<ver>/frida-server-<ver>-android-<arch>.xz
./fridapatch.py frida-server-<ver>-android-<arch>.xz [patch flags...]
```

## Patch tiers

| Flag | Tier | Rewrites | Risk |
|------|------|----------|------|
| *(default)* | `safe` | `re.frida.server`, `frida-agent`, `frida-helper`, thread names (`gmain`, `gdbus`, `gum-js-loop`, `pool-frida`, `pool-spawner`, `frida-main-loop`, `frida-eternal-agent`, `frida-generate-certificate`), `linjector`, `LIBFRIDA`/`libfrida` | none — cosmetic or consistently-renamed paths |
| `--patch-signatures` | `signature` | `FridaScriptEngine`, `GumScript`, `GumInterceptor`, `frida/runtime/`, `frida-gum` (in-memory scan markers, agent-side) | none — never crosses the wire |
| `--patch-rpc` | `rpc` | `frida:rpc` | **hangs spawn** unless the host client is patched too — see below |
| `--aggressive` | all + `frida` | bare `frida` leftovers | **expect breakage** — hits `frida.Error.*` and the JS global |

> **⚠️ `--patch-rpc` — read before using.** `frida:rpc` is the message tag the
> **host frida client** and the **injected agent** must both use. This tool only
> patches the server/agent, so after `--patch-rpc` the agent listens for a
> renamed tag while your host `frida` / `frida-ps` still sends `frida:rpc`. The
> RPC channel never completes: `frida-ps` may work, but **`-f` spawn hangs at
> "Spawning …" with the app frozen** (frida spawns suspended and never resumes).
>
> To actually use it you must **also patch the host client to the same tag**. On
> the host that string lives in editable Python — `frida/core.py` (2
> occurrences) — so rename both to the *exact* replacement the patch chose (use
> `--seed` for a reproducible tag, then read it from the run output). It is
> length/`:`-preserving, e.g. `frida:rpc` → `xxxxx:xxx`. You must redo this on
> every re-patch (new seed = new tag) and on every `frida-tools` upgrade, on
> every host that connects. For almost every engagement this isn't worth it —
> **leave `--patch-rpc` off.** If a target truly memory-scans for `frida:rpc`,
> defeat it with a runtime hook that filters the memory read instead.

> The agent's exported symbol `frida_agent_main` (and `gum_*`), plus its
> `DT_SONAME` `libfrida-agent-raw.so`, are **not** renameable by binary patching
> — they live in the agent's protected dynamic tables, so changing them needs the
> GNU hash rebuilt, which only a source rebuild can do. To beat
> `module-export-scan`, use a from-source anti-detection build
> ([strongR-frida-server](https://github.com/hzzheyang/strongR-frida-server) or
> [phantom-frida](https://github.com/TheQmaks/phantom-frida)), or hook the app's
> `dl_iterate_phdr` / `dlopen` enumeration at runtime.

> The default `safe` tier also renames the bare `frida` **prgname**. GLib formats
> it into `pool-%s`, so a `pool-frida` worker thread shows up in the *target* even
> though `pool-frida` is never a literal in the binary. The rename is null-bounded
> (`\0frida\0`) so `libfrida` / `re.frida.server` stay untouched. Validated
> on-device (Android 14, arm64): after patching, no `gmain`/`gdbus`/`gum-js-loop`/
> `pool-frida`/`pool-spawner` thread remains in the injected process.

## Key options

| Option | Purpose |
|--------|---------|
| `-o, --output` | output path. Default, next to the input: Android `<input>-patched` (a trailing `.xz` dropped), iOS `.deb` `<input>-patched.deb`, iOS Gadget `<name>.dylib`, other iOS Mach-O `<stem>-patched<ext>` |
| `-n, --name` | on-device name (default `sysmon`). Android: the file to push as. iOS `.deb`: the server path `usr/sbin/<name>` and the package `Name`. iOS Gadget: the output file name, which is what dyld lists |
| `-p, --port` | control port, 10000–65534 (default random) |
| `-s, --seed` | RNG seed for a reproducible build |
| `--patch-port` | rewrite the hardcoded default port in `.text` |
| `--keep TOKEN` | leave a token untouched (repeatable). Use the name the indicator table prints; null-bounded tokens also match without the `\0` (`--keep gmain`). An unknown name is a usage error |
| `--max-port-sites` | refuse `--patch-port` above N hits (default 16) |
| `--force` | proceed past the port-site safety limit |
| `--check` | scan/report only, write nothing |
| `--list-detections [android\|ios]` | print the anti-Frida check catalog (default `android`) |
| `--push` | `adb push` the result and `chmod` it (Android only) |
| `--package PKG` | app package shown in the printed example commands (Android only; default `com.example.app`) |
| `--patch-exports` | iOS: rename the agent entrypoint `frida_agent_main` (server + agent trie/symtab) |
| `--forward LPORT[:RPORT]` | iOS: usbmuxd TCP forward to the USB device (stdlib `iproxy`) |
| `--quiet-agent [off\|handler-only]` | iOS: agent starts without Gum's exceptor and exit monitor (no `exit`/`_exit`/`abort`/`signal`/`sigaction` hooks, no crash-signal handlers, no 17.x thread exception ports) |
| `--quiet-tsm` / `--quiet-unwind` | with `--quiet-agent`: also drop the thread-suspend monitor / 17.x unwind broker hooks |
| `--listen-unix` | iOS `.deb`: listen on a unix socket in a root-only 0700 dir — no TCP port at all; host uses `ssh -L` as root |
| `--token [T]` / `--ws-origin [O]` | iOS `.deb` / Gadget config: auth token, required WebSocket Origin (random when no value) |

`--quiet-agent`, `--token` and `--ws-origin` take an optional value, so put the
input path first (`./fridapatch.py frida.deb --token`) or use the `=` form
(`--token=abc`). Otherwise the next argument is read as the value.

## Design guarantees

- **Length-preserving** — every replacement is the exact byte length of the
  original; no offsets move.
- **Character-class-preserving** — lower→lower, upper→upper, digit→digit,
  separators kept; replacements never re-introduce `frida`/`gum`.
- **Consistent** — patterns are applied longest-first against the already-mutated
  buffer, and each functional token maps to one fixed replacement everywhere, so
  the write-path and load-path strings stay in sync.
- **Agent-safe** — the string rewriter never touches a symbol/hash/reloc/code
  region (see below), so the embedded agents keep loading.

## Embedded-agent protection (why spawn keeps working)

`frida-server` embeds **one `frida-agent` .so per architecture** (x86_64 / x86 /
arm64 / arm), and on spawn it writes the target-arch agent to disk and injects
it. Those agents contain the same fingerprint strings we rename — including in
their **`.dynstr`**. Renaming a symbol name in an agent's `.dynstr` *without
rebuilding its `.gnu.hash`* breaks that agent's symbol resolution at load time.
The tell-tale symptom is: **`frida-ps` works but `-f` dies with
`bootstrapper crashed with signal 11`** — because the agent is only mapped into
the target during **spawn**.

To prevent this the patcher parses every embedded ELF and carves out a set of
**protected ranges** — `.dynstr`, `.dynsym`, `.gnu.hash`/`.hash`, `.rela*`,
`.plt`/`.got`, `.init`/`.fini`, and all executable (`SHF_EXECINSTR`) sections, in
the main binary *and* each agent — then skips any string hit that lands inside
one (shown as the `skip` column). Because the agents physically live *inside* the
main binary's ~100 MB `.text`, each agent's **`.rodata`/`.data`** is explicitly
re-opened so the thread-name literals the *target* reads (`gmain`, `gdbus`,
`gum-js-loop`) and the in-memory sourcemaps still get renamed. Net result: every
agent's code and symbol tables stay **byte-identical to stock** (spawn works)
while its observable strings are de-fingerprinted.

## Arch-aware port patching (`--patch-port`)

The port rewrite is **opcode-anchored per architecture**, detected from the ELF
header (`arm64` / `arm` / `x86` / `x86_64`):

- **ARM64** — matches the specific `movz`/`movk w|x` opcode at 4-byte alignment.
- **ARM** — matches both the **Thumb-2 `MOVW`** (T3 encoding, the usual
  armeabi-v7a build) and the A32 `MOVW rd` encoding.
- **x86 / x86_64** — matches `mov r32, imm32` (`B8+rd`, incl. `REX.B` for
  `r8d–r15d`) and rewrites **only the 4 immediate bytes**, keeping the opcode.

Because it anchors on the opcode, it will **never** overwrite a data word or an
unrelated instruction whose operand merely equals the port — e.g. a `call rel32`
whose displacement happens to be `0x69a2`. (A naive bare-value scan on x86 would
corrupt exactly those, breaking call targets.) Anything on an unrecognised arch
skips immediate patching entirely and relies on the runtime `-l` flag.

The immediate scan runs over the **main server's own code only** — every
embedded per-arch agent is carved out of the range first, so a port-valued
constant *inside an agent* can never be mistaken for the listener port and
corrupted (which would break spawn). The tool drops the `-l` flag from the start
command **only when it actually rewrote a control-port immediate**; if it finds
just the ASCII/help copy of the port (or nothing on that arch), it keeps `-l` so
the server still lands on the right port.

## What it can NOT fix (needs a Frida-side hook)

`port-sweep` · `anon-exec-mappings` · `module-export-scan` · `tracer-pid` ·
`inline-hook-check` · `code-integrity-crc` · `exec-page-perms` ·
`named-pipe-fd-scan` · `timing-hook-check` ·
`java-layer-gates` (RootBeer / jail-monkey / DexGuard / Play Integrity).

These are behavioral, not string-based — patching the server binary cannot help.
Run `--list-detections` for the full catalog and per-check mitigation notes.

## Driving the patched server

```bash
# stage
adb push sysmon /data/local/tmp/sysmon
adb shell "su -c 'chmod 755 /data/local/tmp/sysmon'"

# start (moved port via -l, or compiled-in via --patch-port)
adb shell "su -c '/data/local/tmp/sysmon -l 127.0.0.1:<PORT> -D'"

# forward + drive — USB mode (-U) probes the default port only, so use -H
adb forward tcp:<PORT> tcp:<PORT>
frida-ps -H 127.0.0.1:<PORT>
frida -H 127.0.0.1:<PORT> -f com.example.app -l bypass.js
```

> `-U` / `frida-ps -U` will **not** see this server — always connect with
> `-H 127.0.0.1:<PORT>`.

## iOS

The same tool takes iOS inputs; the format is auto-detected (`.deb`, thin/FAT
Mach-O, `.gz`/`.xz` gadget), or `--fetch` one with an iOS `--arch`:

| `--arch` | Release asset | Install prefix |
|---|---|---|
| `ios-rootless` | `frida_<v>_iphoneos-arm64.deb` | `/var/jb` (Dopamine, palera1n rootless) |
| `ios-rootful` | `frida_<v>_iphoneos-arm.deb` | `/` (checkra1n, unc0ver, palera1n rootful) |
| `ios-roothide` | `frida_<v>_iphoneos-arm64e.deb` (17.x+) | jbroot-relative |
| `ios-gadget` | `frida-gadget-<v>-ios-universal.dylib.gz` (`--fetch`; a local `.xz` or plain `.dylib` also works) | app bundle / tweak loader |

```bash
# frida-server .deb - recommended (match the version to your host frida-tools)
./fridapatch.py --fetch 17.32.1 --arch ios-rootless \
    -o sysmon.deb -s 1337 -p 41337 --patch-port --patch-signatures --patch-exports

# Frida Gadget - neutral file name, moved port
./fridapatch.py frida-gadget-17.32.1-ios-universal.dylib.xz -n libsysinfo \
    -p 45678 --patch-port --patch-signatures

# iOS check catalog / reach the device without iproxy
./fridapatch.py --list-detections ios
./fridapatch.py --forward 2222:22      # then: ssh -p 2222 mobile@127.0.0.1
./fridapatch.py --forward 41337        # then: frida -H 127.0.0.1:41337 ...
```

What the `.deb` rewrite does, on top of the string tiers:

- **Server + agent Mach-Os** (FAT arm64 + arm64e): strings are rewritten outside
  a protected set (load commands, every instruction section, pointer/`__objc_*`
  sections, `__LINKEDIT`, the signature) — the install name and the code-signing
  identifiers are re-opened on purpose (the identifier `frida-agent-<hash>` and
  the designated requirement's `identifier "frida-gadget-…"` are the most
  visible markers left in a mapped `__LINKEDIT`).
- **Agent path stays consistent.** The server derives its sysroot from its own
  path (everything before the last `/usr/`) and appends the agent path baked in
  as `/usr/lib/frida/frida-agent.dylib` (16.x) or `frida-1.0` + `frida-agent.dylib`
  (17.x). Both halves are renamed with one map, and the package files are moved
  to match: `usr/sbin/frida-server → usr/sbin/<-n>`, `usr/lib/frida(-1.0)/ →
  usr/lib/<x>(-1.0)/`, `frida-agent.dylib → <y>.dylib`. A consistency check
  refuses to write a package whose server would look for an agent it does not
  contain.
- **Package identity**: the LaunchDaemon `re.frida.server.plist` → `<label>.plist`
  (`Label`/`Program`/`ProgramArguments` rewritten; `-l 127.0.0.1:<port>` added
  when the port is not compiled in), the maintainer scripts, and the control
  file (`Package`, `Name`, `Description`, `Maintainer`; `Conflicts:
  re.frida.server`). A sandboxed app can `access()` the stock server, agent dir,
  plist **and** `/var/jb/var/lib/dpkg/info/re.frida.server.list` - all renamed.
- **`--patch-port`**: the `movz w<n>, #27042` sites in **both** slices of the
  server/gadget `__text` (16.x: `w3`; 17.x: `w2` + `w10`).
- **Code signature**: the ad-hoc CodeDirectories (SHA-1 + SHA-256, 4 KiB pages)
  are re-hashed **in place** — code pages and the special slots whose blobs are
  embedded (requirements, entitlements). No `ldid` needed. A jailbreak trusts
  the new CDHash at exec (Dopamine: launchd spawn hook). The stock Gadget is
  developer-signed (an Apple CMS over its CodeDirectory), which no patched file
  can keep, so it is converted to ad-hoc (`CS_ADHOC` set, CMS blob emptied in
  place) instead of shipping a signature that claims to be valid and is not.
  Use the printed `jbctl trustcache add` lines, or re-sign the IPA.
- **`--patch-exports`**: renames `_frida_agent_main` in the agent's export trie
  and symtab and `frida_agent_main` in the server together, then re-walks the
  trie to prove the new name resolves.
- Output `.deb` is rebuilt with GNU tars + xz (preset 1); a seeded build is
  byte-reproducible (the archive timestamps are the input's, not the clock).

Gadget specifics: `FridaGadget` (install name) and `frida-gadget` (thread name
`frida-gadget-tcp-<port>`, identifiers) are rewritten; name the **file** neutrally
with `-n` (that is what `_dyld_get_image_name` returns). On a jailbroken device
you can skip re-signing an IPA and tweak-inject it (`/var/jb/usr/lib/TweakInject/`
+ a bundle filter plist) — but Dopamine does **not** auto-trust that dylib
(dyld: `code signature invalid`), so run the `jbctl trustcache add <cdhash>`
lines the tool prints.

### Verified on device

iPhone XR, iOS 15.0.2, Dopamine 2.x (rootless), Frida 17.32.1, measured from
**inside** a test app by an in-process detector (native `mach_vm_region` walk
+ memmem, `task_threads`/`pthread_getname_np`, loopback connect + `/ws`
upgrade sweep, dyld image list, `access()` on artifacts, exception ports,
`P_TRACED`, prologue checks):

| Check | Stock 17.32.1 .deb | `--patch-port --patch-signatures --patch-rpc --patch-exports` |
|---|---|---|
| connect 127.0.0.1:27042 | open | closed (listens on the compiled-in port) |
| memory markers (frida-agent, FridaScriptEngine, GumScript, frida:rpc, gum-js-loop, frida_agent_main, frida/runtime/, frida-gum/, …) | 12 token families hit | none |
| thread names | `gmain gdbus gum-js-loop pool-spawner pool-0 gum-exception-s` | all random |
| sandbox-visible files (server, agent dir, plist, dpkg list) | 4 | 0 |
| dyld image names | clean | clean |
| QJS + V8 scripts, RPC | work | work (RPC with a client patched to the same tag) |

Gadget 17.32.1 (`--patch-port --patch-signatures`, tweak-injected): loads,
listens on the moved port, thread names random, no dyld/file hits; only
`frida:rpc` remains (add `--patch-rpc`). Offline the tool also round-trips the
16.1.10 / 16.7.19 / 17.32.1 rootless, rootful and roothide `.deb`s (signature
verified on every slice).

### Real apps with anti-Frida checks

Each app was driven through its own UI (accessibility tree, no source changes)
and gave the result below. Same device. Hardened server =
`--patch-port --patch-signatures --patch-rpc --patch-exports --quiet-agent
--ws-origin --token`. Hardened gadget = `-n libsysinfo --patch-port
--patch-signatures` (ElleKit TweakInject).

| App (check) | Stock | Hardened |
|---|---|---|
| [NVISO frida-ios-playground](https://github.com/NVISOsecurity/frida-ios-playground) 4.01: bind 127.0.0.1:27042, fail = Frida | "Frida detected! Frida has been detected on port 27042" | "Success! Frida was not detected!" |
| Playground 4.03: dyld image named `FridaGadget` (gadget) | "Frida detected! The frida-agent library was found" | "Success! Frida was not detected!" |
| [shy](https://github.com/dipa96/shy) (IOSSecuritySuite `amIReverseEngineered`) | Reverse Engineering: TRUE | Reverse Engineering: FALSE |

The jailbreak flag (IOSSecuritySuite `amIJailbroken`) is outside this tool's
scope and still needs its own bypass script.

Gadget `on_load: "wait"` from a TweakInject dylib: the frida client's
connection is accepted and then closed, and SpringBoard kills the app after 20 s
(`0x8badf00d`, process-launch watchdog). Use `"resume"` for tweak injection, or
spawn through the server when hooks have to land before app code runs.

### Beyond strings: hooks, listener, residue

Statically verified on 16.1.10 / 16.5.9 / 16.7.19 / 17.32.1 (arm64 + arm64e,
signature re-checked). Device-verified on the setup above (17.32.1 rootless),
measured from inside the app (the "app view" is what the app's own code sees,
e.g. `task_threads()` called from the app rather than from the agent):

| Check (in-app) | Stock | `--quiet-agent` | `--quiet-agent --quiet-tsm` |
|---|---|---|---|
| inline-hooked libsystem prologues | 9: `exit _exit abort signal sigaction task_threads thread_suspend thread_resume _dyld_find_unwind_sections` | 4: `task_threads thread_suspend thread_resume _dyld_find_unwind_sections` | 1: `_dyld_find_unwind_sections` |
| raw `SYS_sigaction` handler owner (SEGV/BUS/ILL/FPE/TRAP/ABRT) | anonymous memory (Gum) — and the hooked `sigaction()` reports the app's | the app | the app |
| thread exception ports | on `gum-js-loop` | none | none |
| `gum-exception-server` thread | yes | no | no |
| threads the app's `task_threads()` sees | 4 (Frida's hidden) | 4 (Frida's hidden) | 10 (Frida's visible, renamed) |
| resident-notifier magic in memory (with `--patch-signatures`) | 1 hit | none | none |
| dyld `decDlRefCount` hook, ~29 MB anon r-x | yes | yes | yes |

Stable under a typical workload (ObjC class enumeration, `ObjC.choose` heap
scan, Interceptor attach/replace, export walks). The documented cost is
real: a script that reads an invalid pointer **kills the app** (stock throws a
JS error), so guard your own reads (`mach_vm_read_overwrite` returns an error
instead of faulting). Prefer `--quiet-agent` alone (keeps the
thread-suspend monitor's cloaking) unless the app checks `task_threads`
prologues.

Listener, 17.32.1 rootless:

| Check | Result |
|---|---|
| `--ws-origin` + `--token` over TCP | `/ws` upgrade without/with a wrong `Origin` → `403`; right one → `101`. frida-ps: no `--origin` → "incorrect origin"; no `--token` → "not authorized"; both → works |
| `--listen-unix`: in-app port sweep 1024–65535 | no Frida listener (only the jailbreak's own ports) |
| `--listen-unix`: socket perms | dir `drwx------ root`, socket `srwx------ root`; plist 0600 loads under launchd |
| `--listen-unix`: app (`connect()` from inside the sandboxed app) | `EACCES` |
| `--listen-unix`: restart (`launchctl kickstart -k`, twice) | comes back each time (stale socket removed) |
| `--listen-unix`: host | `ssh -L 127.0.0.1:27042:<sock> root@…` + `frida-ps --token` works |
| full in-app detector, `--patch-port --patch-signatures --patch-rpc --patch-exports --quiet-agent --listen-unix --token` | all 15 memory token families clean, no listener, no Frida thread visible to the app, no files; left: TSM + unwind + dyld hooks, anon r-x |

Device findings that shaped the code: launchd's default `PATH` has no
`mkdir`/`chmod`/`rm` on a rootless jailbreak (they live in `/var/jb/usr/bin`),
so the wrapper sets one; Procursus OpenSSH refuses unix-socket forwarding for
non-root users (`refused streamlocal port forward`), so the socket is
root-only and the tunnel is `root@`; on rootless Dopamine root's SSH home is
`/var/jb/var/root` (from `/var/jb/etc/passwd`), not `/var/root`.
`CS_DEBUGGED` (`csops`) is already set on apps before any attach on Dopamine —
a jailbreak signal, not a Frida one.

- **`--quiet-agent`**: even an empty script leaves Gum hooks in libsystem —
  `exit`/`_exit`/`abort` (exit monitor), `signal`/`sigaction` + crash-signal
  handlers (exceptor), and on 17.x per-thread Mach exception ports served by a
  `gum-exception-server` thread. The agent's `Runner.start()` parses its
  options (`exceptor:off`, `exit-monitor:off`, …) and then reads each one from
  a single `ldr wN,[x19,#off]`. The tool finds those loads through the option
  strings (no symbols) and turns each into `movz wN,#value`, so the agent starts
  quiet whatever the host sends. `--quiet-tsm` also drops the
  `task_threads`/`thread_suspend`/`thread_resume` hooks. Those hooks are also
  what hides Frida's threads from `task_threads()` called by app code, so the
  renamed threads become visible. `--quiet-unwind` drops the 17.x
  `_dyld_find_unwind_sections` hook. Costs:
  - A bad memory read in a script crashes the app instead of throwing.
  - `Process.setExceptionHandler` is gone.
  - Messages sent right before `exit()` can be lost.

  The host-side equivalents are frida-tools `--exceptor off
  --disable-exit-monitor …`, or `device.attach(pid, exceptor="off",
  exit_monitor=False)`.
- **`--listen-unix`**: the LaunchDaemon runs `sh -c 'umask 077; mkdir <0700 dir>;
  rm -f <sock>; exec <server> -l unix:<sock>'`. There is no TCP listener, so
  there is nothing to probe, sweep or send a D-Bus `AUTH` to. Reach it with
  `ssh -L 127.0.0.1:27042:<sock> root@…` (the tool prints the line). Root
  SSH needs a key: OpenSSH refuses root password logins by default, and
  Procursus sshd refuses unix-socket forwarding for `mobile`. One-time setup
  on rootless Dopamine (root's home there is `/var/jb/var/root`; rootful:
  `/var/root`):
  `cat ~/.ssh/id_ed25519.pub | ssh -p 2222 mobile@127.0.0.1 'sudo mkdir -m 700 -p
  /var/jb/var/root/.ssh && sudo tee -a /var/jb/var/root/.ssh/authorized_keys >/dev/null
  && sudo chmod 600 /var/jb/var/root/.ssh/authorized_keys'`.
  Rootless and rootful only.
- **`--ws-origin` / `--token`** (TCP fallback): `--origin` makes a `/ws`
  upgrade without the right `Origin` get `403` instead of `101`. `--token` is
  checked after the upgrade, so it hides nothing from a sweep, but it stops
  another local process from driving the server. The plist becomes mode 0600
  whenever it carries a token or a socket path. libsoup's distinctive
  "Received invalid WebSocket request" error pages are always rewritten
  (same length, space-padded). A 403/400 HTTP server on a random loopback
  port is still an anomaly a generic sweep can flag — use `--listen-unix`
  where you can.
- **Crash logs**: frida-server injects a helper into `ReportCrash` (once a
  client has connected) that forces a report for crashes iOS would not log,
  and names it `<proc>-<date>.ips.forced-by-frida` — for any process, attached
  or not. Apps can't read that directory, but Settings → Analytics Data and a
  forensic pull can. The safe tier renames the suffix (`.forced-by-<random>`;
  writer and reader are in the same embedded script). Device-verified on 17.32.1.
- **Safe tier**: the `frida-XXXXXX` mkstemp templates. **With
  `--patch-signatures`**: the `FridaAnonymous` ObjC-bridge class prefix (16.x
  agent / 17.x server bundle) and the 17.x resident add-image notifier magic
  `0x4d6f644e6f746679`. That magic sits on an RW page that stays in the
  target **after detach**; it is written and matched from one `movz/movk`
  site.

### iOS notes

- **Not fixable by patching** (`--list-detections ios`):
  - ~29 MB of **anonymous r-x memory** outside every dyld image, which is the
    agent mapped by GumDarwinMapper. Note that `proc_regionfilename()` walks
    forward to the next file mapping, so a naive scanner labels it
    `dyld_shared_cache_*`; the earlier "cache-backed" reading here was that
    artifact.
  - On 17.x, dyld's `decDlRefCount` hook and the resident notifier pages.
  - Hooks your own script adds.
- `frida -U` probes 27042 only — connect with `-H 127.0.0.1:<port>` through
  `--forward <port>` (or `iproxy`).
- Frida 16.x servers time out attaching to apps on current Dopamine 2.x builds
  (16.7.19 still attaches to plain root processes); 17.x attaches to a freshly
  launched app — launch with `uiopen --bundleid <id>` (or tap it), then attach
  by pid/name. Spawn (`-f`) under 17.32.1 crashed inside Dopamine's dyld on
  that device; that is the jailbreak, not the patch (stock does the same).
- `--patch-rpc` has the same host-side requirement as on Android: patch
  `frida/__init__.py` (17.x) / `frida/core.py` (16.x) to the same tag, or RPC
  hangs.

## Changelog

### 2026-12-20 (two-agent review: correctness + cleanliness)

Every fix verified offline. On the device (iPhone XR, iOS 15.0.2, Dopamine), the
ad-hoc Gadget loaded and listened on its compiled-in `--patch-port` port with no port in
its `.config`. It passed Playground 4.01 + 4.03, while a stock Gadget on the same path
(default name and port) failed both. 38 regression cases (Android, the 7 iOS `.deb`s × 3
flag sets, Gadgets, `--check`, error paths, `--help`, both catalogs) give
byte-identical outputs before and after the refactor. The two deliberate
output changes are the Gadget signature and the `.deb` timestamps below.

- **Gadget signature**: a patched Gadget kept Apple's developer CMS signature,
  which no longer matched, while verification said "signature OK". It is now
  converted to ad-hoc, and verification flags any stale CMS.
- **Reproducible `.deb`**: the ar headers carried the current time; a seeded
  build now gives the same bytes on every run.
- **Port claimed as compiled in when it wasn't**: the port counts as compiled in
  only if *every* listener slice was rewritten. Otherwise the plist / `.config`
  keeps `-l`.
- **Default ports**: `-p 27042/27043/27052` now warns on iOS too, and coverage
  says NOT COVERED (it used to claim "covered via -l 127.0.0.1:27042").
- **Safer output**: writes are atomic (temp file + rename), next to the input
  by default (iOS used the current directory). Ctrl-C or a bad `-o` leaves no
  truncated file and does not clobber an earlier good build.
- **Input checks**: a truncated Mach-O / FAT slice is rejected instead of
  being written out. A truncated `.gz`/`.xz` gets a clear message. `-n` must
  be a plain file name (it was able to put `../` into the package or add a
  dpkg field).
- **`--patch-exports`** aborts if any server slice lacks the entrypoint string.
- **`--forward`** validates ports and no longer hangs on a short usbmuxd reply.
- **`--fetch` resume**: a `.part` larger than the asset is re-downloaded
  instead of being accepted as complete.
- **One rule for flags meant for the other platform**: a usage error, exit 2
  (`--push`/`--package` on iOS, `--quiet-agent` or `--patch-exports` on a
  Gadget, `--listen-unix` on roothide).
- **Cleanup**: Android and iOS share the seed/port, tier-selection, port-site,
  coverage, `--check` and catalog helpers. The Mach-O signature helpers share
  one page-hash routine. All imports are at the top, dead code is gone, scan
  windows are named, and the help and README match the flags.
- **Re-sign, stale CodeDirectory**: page hashes are written slot by slot again.
  A shipped SDK framework carried an old SHA-1 CD whose code limit runs into the
  signature itself, so computing every hash up front left 5 slots wrong.
- **Final review pass**:
  - Android's default output keeps the input's folder even when a folder name
    contains `.xz`.
  - `--listen-unix` no longer prints a TCP port it doesn't use.
  - `-p 27043 --patch-port` on Android is skipped like on iOS; it used to move
    the immediates to another probed port.
  - `--keep` accepts the printed names (`gmain`) and rejects unknown ones.
  - A missing or failing `adb` with `--push` now exits 1, on stderr.
  - Ctrl-C always exits 130.
  - Dead Mach-O fields were removed.

### 2026-12-20 (iOS, part 2 device-verified)

- Safe tier: `.forced-by-frida` crash-log suffix renamed (server's ReportCrash
  helper). The printed install steps say to remove an earlier fridapatch build
  first (new label, same server path → dpkg file conflict).
- `--quiet-agent`, `--quiet-tsm`, `--listen-unix`, `--ws-origin`/`--token`
  verified on device (tables above).
- `--listen-unix`: the wrapper sets `PATH` (launchd's default has no
  coreutils on rootless — the job exited with status 5 before this fix).
  Dropped the `mobile` variant: Procursus sshd refuses unix-socket forwarding
  for non-root users. The printed setup now names the right root home
  (`/var/jb/var/root` on rootless).
- Validated against public anti-Frida apps (NVISO Playground, shy /
  IOSSecuritySuite): stock is detected,
  hardened server and gadget are not (table "Real apps with anti-Frida
  checks").

### 2026-12-19 (iOS, part 2: from source research)

- `--quiet-agent [off|handler-only]`, `--quiet-tsm`, `--quiet-unwind`:
  agent start-option defaults patched at their single consumer load.
- `--listen-unix`, `--token`, `--ws-origin`: LaunchDaemon
  listener options (plist 0600); Gadget config gets `token`/`origin`.
- libsoup WebSocket error pages rewritten; `frida-XXXXXX` templates,
  `FridaAnonymous` prefix and the 17.x resident-notifier magic renamed.
- Detection catalog corrected: the 17.x agent is anonymous r-x memory, not
  shared-cache-backed; adds thread exception ports, signal-handler ownership,
  the thread-suspend monitor's `task_threads()` cloaking.

### 2026-12-19 (iOS)

- **iOS support**: `.deb` (rootless / rootful / roothide), standalone Mach-O
  server/agent, and Frida Gadget (`.gz`/`.xz`). Mach-O FAT parsing, protected
  ranges, in-place ad-hoc code-signature re-hash (code pages + special slots),
  `.deb` repack with renamed paths / LaunchDaemon / dpkg identity, arm64
  `movz` port patching per slice.
- New flags: `--patch-exports`, `--forward`, `--list-detections ios`, iOS
  values for `--arch`/`--fetch`.
- `pool-%d` (GLib worker thread format) is renamed with the `%d` kept.
- Device-verified on Dopamine (iOS 15.0.2) with Frida 17.32.1: see
  [Verified on device](#verified-on-device). Android output for the same
  inputs/seed is byte-identical to before the change.

### 2026-11-21 (safety guards + correctness, from a multi-agent review)

A four-agent review of the tool against frida-core 16.6.1/17.27.4 source and the
binary found two ways `--aggressive` could brick a session, plus several wrong
outputs. All verified offline (no device).

- **`--aggressive` can no longer soft-reboot a device or break spawn.** A new
  *never-touch* guard protects byte ranges that are integrity-checked or resolved
  by name at load time, in addition to the symbol/hash/code ranges:
  - the **V8 startup-snapshot version string** `<x.y.z>-frida` and the V8 embedder
    string `-frida`. The snapshot is adler32-checksummed and V8 FATALs on a
    mismatch; on frida ≤17.5 the system_server agent boots V8 at server start, so
    a corrupted snapshot takes down **system_server → device soft-reboot**.
    Verified: after `--aggressive`, all four agents' 512 KB snapshot windows are
    now byte-identical to stock.
  - the agent entrypoint **`frida_agent_main`**. The injector `dlsym()`s this
    exact string from the server's `.rodata`; renaming only that copy (the agents'
    `.dynstr` copies are already protected) made **every attach/spawn fail**.
    Renaming it safely needs a full-export rename (since added as `--patch-exports`,
    iOS only).
  - the 17.6+ **zymbiote** payload symbols/socket placeholder (partial rename
    `assert()`s and aborts the server at startup).
  `--aggressive` still rewrites the D-Bus wire names, so a stock host client can't
  talk to the result — its warning now says so.
- **No more cluster pass.** frida-server never binds a cluster listener (it creates
  one CONTROL `WebService`), so the old pass that "moved" `27043`/`27052` only
  rewrote dead library code. `DEFAULT_CLUSTER_PORT` is corrected to `27052` (kept
  for reference only); the random-port generator now avoids `FRIDA_PROBED_PORTS` =
  `27042`/`27043`/`27052`, since detectors still probe `27043`. The `(cluster port
  N+1)` banner is gone.
- **Fixed the printed run command.** Dropped `--no-pause`, which frida-tools ≥12
  removed (spawned processes resume by default) — the copy-paste line errored out.
- **Fixed `--push` quoting.** `su -c '<cmd>'` is now one shell word, so the device
  `su` receives the whole `chmod` command instead of just `chmod`.
- **Fixed the embedded-ELF extent calc.** It counted `SHT_NOBITS` (`.bss`), which
  overshot each agent image by up to ~0.4 MB and made the last agent's extent run
  into the main server's `.text`, hiding ~8 KB of main code from the port scan.

### 2026-11-15 (correctness + ARM/agent hardening)

- **`--patch-port` no longer over-promises.** The `-l` flag is dropped from the
  start command **only when a control-port instruction immediate was actually
  rewritten** — previously an ASCII/help-text hit (or a cluster-only hit) could
  make the tool claim "port compiled in" while the server still bound the
  default port. A warning now fires when only non-functional copies were found.
- **Port immediates are scanned in main-server code only.** The embedded
  per-arch agents are carved out of the scan range, so a port-valued constant
  inside an agent can no longer be mis-patched and break spawn. Verified by
  byte-diff: a full `--patch-port --patch-signatures` run changes **zero** bytes
  in any agent's protected sections, and the only `.text` edits are the port
  immediates (opcode preserved).
- **ARM `--patch-port` now covers Thumb-2.** Emits both the Thumb-2 `MOVW` (T3)
  and A32 encodings — armeabi-v7a frida-server is normally Thumb-2, which the
  old A32-only matcher missed.
- **`gmain` / `gdbus` thread names are null-bounded** (`gmain\0` / `gdbus\0`) so
  they can't corrupt a longer string that merely begins with them.
- **Honest detection-coverage report.** Each vector is scored against the
  specific indicator tokens actually present in the build; a token left intact
  shows `partial (n/m) - enable <flag>` instead of a blanket "covered".
- **`--check` returns a real exit code** (non-zero when verification fails),
  seed-reproducible builds no longer depend on whether `-p` was passed, and
  `--push` shell-quotes the device path.

### 2026-08-11 (detection coverage)

- **New thread-name literals rewritten in the `safe` tier**: `frida-main-loop`,
  `frida-eternal-agent`, `frida-generate-certificate`. These are real 16.x
  thread/GSource names that a `/proc/self/task/*/comm` scan (or in-memory scan)
  still catches after the old patch — the long ones truncate to `frida-eternal-a`
  / `frida-generate-` in `comm` but still start with `frida`. Closes a gap in the
  already-"covered" `thread-name-scan` vector.
- **`GumInterceptor` added to `--patch-signatures`** alongside `GumScript` — an
  in-memory Gum marker that never crosses the wire.
- **`--list-detections` catalog expanded** with four runtime/behavioural vectors
  that binary patching can't fix (documented with the right Frida-side mitigation):
  `code-integrity-crc`, `exec-page-perms`, `named-pipe-fd-scan`, `timing-hook-check`.
- **`module-export-scan` note updated** to include the `libfrida-agent-raw.so`
  `DT_SONAME` and point at source-rebuild servers (strongR-frida / phantom-frida).

### 2026-08-11

- **`--patch-port` no longer prints a redundant `-l`.** When the default port is
  compiled into the binary the start command is just `<name> -D`; an inline
  fallback (`-l 127.0.0.1:<port>`) is shown in case a build encodes the default
  in a form the opcode-anchored rewrite doesn't catch. Without `--patch-port`,
  `-l 127.0.0.1:<port>` is still printed as the authoritative way to move the
  listener.
- **Warn when `-p/--port` is a Frida default (`27042`/`27043`)** — that made
  `--patch-port` a silent no-op and left the default-port probe firing.
- **`-p/--port` help text corrected to `10000-65534`** (was `10000-65535`; the
  upper bound is 65534 so the ASCII literal stays 5 digits).
- Dropped the trailing "Still uncovered … / Run `--list-detections`" footer from
  the driving-commands output. The catalog still prints via `--list-detections`.
