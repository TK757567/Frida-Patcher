#!/usr/bin/env python3
"""
fridapatch.py - harden frida-server (Android ELF, iOS .deb) and iOS Frida Gadget
against in-app anti-Frida checks.

Takes a stock Frida release artifact (an Android server, optionally still .xz;
an iOS frida-server .deb; an iOS Gadget, .gz/.xz or plain), rewrites every string
an app can fingerprint, optionally moves the hardcoded default port, and prints
the exact commands to install and drive it.

All patches are LENGTH-PRESERVING: no offset in the ELF / Mach-O ever moves, so
the binary stays valid without relocating a single header. Every occurrence of a
given token is rewritten to the same replacement, which is what keeps the
functional strings (agent filename, temp dir, agent entrypoint symbol)
internally consistent. On iOS the ad-hoc code signature is re-hashed in place
(page + special-slot hashes), and the .deb's paths, LaunchDaemon plist and dpkg
metadata are renamed to match.

  Android:
  ./fridapatch.py frida-server-16.1.10-android-arm64.xz -o sysmon
  ./fridapatch.py --fetch 16.6.1 --arch x86_64 -o sysmon --patch-port
  ./fridapatch.py --fetch 16.1.10 --arch arm64 --patch-signatures
  ./fridapatch.py fs --check
  ./fridapatch.py fs --list-detections

  iOS:
  ./fridapatch.py --fetch 17.32.1 --arch ios-rootless --patch-port --patch-signatures
  ./fridapatch.py frida_17.32.1_iphoneos-arm64.deb -o sysmon.deb --patch-exports
  ./fridapatch.py frida_17.32.1_iphoneos-arm64.deb -o sysmon.deb --patch-signatures \
        --patch-exports --quiet-agent --listen-unix --token     # no TCP port, no exit/signal hooks
  ./fridapatch.py frida-gadget-17.32.1-ios-universal.dylib.xz -n libsysinfo --patch-port
  ./fridapatch.py --list-detections ios
  ./fridapatch.py --forward 2222:22        # usbmuxd TCP forward, no iproxy needed

Supported --arch values: arm, arm64, x86, x86_64 (Android frida-server) and
ios-rootless, ios-rootful, ios-roothide, ios-gadget.
"""

from __future__ import annotations

import argparse
import bisect
import gzip
import hashlib
import io
import itertools
import json
import lzma
import os
import plistlib
import random
import re
import secrets
import select
import shlex
import socket
import string
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
import zlib

# --------------------------------------------------------------------------
# Catalog of anti-Frida checks seen in the wild, and what actually mitigates
# each one. "binary" = this script fixes it. "runtime" = needs a Frida-side
# hook; no amount of patching the server helps.
# --------------------------------------------------------------------------

DETECTIONS = [
    dict(id="default-port-probe", fix="binary",
         what="connect() to 127.0.0.1:27042 / :27043",
         how="TCP connect with a short timeout; a successful connect == Frida",
         note="Killed by --port (runtime -l flag) or --patch-port (hardcoded default)."),
    dict(id="port-sweep", fix="runtime",
         what="sweep every listening port, D-Bus handshake on each",
         how="reads /proc/net/tcp, connects, sends \\x00AUTH\\r\\n, matches the "
             "D-Bus REJECTED/OK reply that frida-server speaks",
         note="Moving the port does not help. Hook the app's socket/connect or "
              "use frida-gadget over a unix socket instead."),
    dict(id="proc-maps-scan", fix="binary",
         what="/proc/self/maps contains frida / frida-agent / gum-js / gadget / "
              "linjector / re.frida.server",
         how="the injected agent is mmap'd from a file path holding those names",
         note="Fixed: the agent filename and its temp dir are both renamed."),
    dict(id="anon-exec-mappings", fix="runtime",
         what="counts anonymous r-xp / rwxp regions in /proc/self/maps",
         how="Gum's code allocator (Interceptor trampolines, Stalker) needs "
             "anonymous executable pages; stock apps have almost none",
         note="Not a string. Hook the maps read, or minimise hook count."),
    dict(id="thread-name-scan", fix="binary",
         what="/proc/self/task/*/comm == gmain / gdbus / gum-js-loop / "
              "pool-frida / pool-spawner / frida-main-loop / frida-eternal-agent "
              "(comm 'frida-eternal-a') / frida-generate-certificate "
              "(comm 'frida-generate-')",
         how="glib and gum name their worker threads via pthread_setname_np; long "
             "names are truncated to 15 chars in comm but still start with 'frida'",
         note="Fixed: gmain/gdbus/gum-js-loop/pool-spawner plus the frida-main-loop/"
              "frida-eternal-agent/frida-generate-certificate names are rewritten, "
              "and the bare 'frida' prgname that GLib formats into 'pool-%s' is "
              "renamed too, so the pool-frida worker no longer appears."),
    dict(id="process-scan", fix="binary",
         what="walk /proc/*/cmdline and /proc/*/comm for frida-server, "
              "frida-helper, frida-inject, linjector",
         how="ps-equivalent over procfs, or Runtime.exec(\"ps\")",
         note="Fixed by the string rewrite PLUS pushing under a neutral filename "
              "(--name), since comm is derived from argv[0]."),
    dict(id="memory-signature-scan", fix="binary",
         what="scan mapped ranges for LIBFRIDA / frida:rpc / FridaScriptEngine / "
              "the frida-gum and frida/runtime/ sourcemap paths in the agent",
         how="reads maps, then memcmp/strstr over each readable range",
         note="LIBFRIDA and libfrida fixed by default. FridaScriptEngine, "
              "GumScript and the JS sourcemap paths need --patch-signatures. "
              "frida:rpc needs --patch-rpc (it breaks rpc.exports)."),
    dict(id="module-export-scan", fix="runtime",
         what="dl_iterate_phdr + walk .dynsym / DT_SONAME of each module for "
              "frida_agent_main, gum_* exports, or the libfrida-agent-raw.so soname",
         how="manual ELF parse of loaded objects; survives a filename rename",
         note="Binary patching cannot help: the exported symbol AND the DT_SONAME "
              "(libfrida-agent-raw.so) live in the agent's protected dynamic tables "
              "- renaming them means rebuilding its GNU hash, which only a source "
              "rebuild does (strongR-frida-server / phantom-frida). Otherwise hook "
              "the app's dl_iterate_phdr / dlopen enumeration at runtime."),
    dict(id="file-artifact-scan", fix="binary",
         what="access()/stat() on /data/local/tmp/frida-server, "
              "/data/local/tmp/re.frida.server, .../frida-agent-64.so",
         how="cheap filesystem probe, runs even before the port check",
         note="Fixed by the rename of re.frida.server + the --name you push as."),
    dict(id="unix-socket-scan", fix="binary",
         what="/proc/net/unix contains linjector / frida",
         how="the spawn-gating injector opens an abstract unix socket",
         note="Fixed: linjector is rewritten."),
    dict(id="tracer-pid", fix="runtime",
         what="/proc/self/status TracerPid != 0, or the app self-ptraces",
         how="frida spawn-mode attaches with ptrace during early injection",
         note="Attach to an already-running process instead of -f, or hook the "
              "status read. Not a property of the server binary."),
    dict(id="inline-hook-check", fix="runtime",
         what="CRC / first-16-bytes check of libc, libart and JNI entrypoints",
         how="looks for the b/ldr x16;br x16 trampoline Interceptor writes",
         note="Hook the verifier itself, or replace Interceptor hooks with "
              "Stalker / breakpoint-free strategies."),
    dict(id="code-integrity-crc", fix="runtime",
         what="checksum a native lib / libc .text on disk and compare with the "
              "same range mapped in memory; any inline hook diverges",
         how="reads the file + /proc/self/mem (or the mapped copy) and memcmp's; "
              "a superset of inline-hook-check that catches hooks anywhere in .text",
         note="Not a string. Same mitigation as inline-hook-check: hook the "
              "verifier, or use Stalker / non-patching hook strategies so .text "
              "stays byte-identical to disk."),
    dict(id="exec-page-perms", fix="runtime",
         what="/proc/self/maps shows a NAMED native lib's .text as rwxp "
              "(writable+executable)",
         how="Interceptor mprotect's the target page rw- to write its trampoline; "
             "a stock lib .text is r-xp, so rwxp on a named module is a tell",
         note="Distinct from anon-exec-mappings (which counts ANONYMOUS exec "
              "pages). Not a string - hook the maps read, or restore page perms "
              "to r-xp after installing the hook."),
    dict(id="named-pipe-fd-scan", fix="runtime",
         what="/proc/self/fd symlinks resolve to frida agent<->server pipes or "
              "the injector's abstract unix socket",
         how="readlink() every /proc/self/fd/* looking for pipe:/socket targets "
             "tied to the injection channel",
         note="The abstract-socket name is de-fingerprinted via linjector (see "
              "unix-socket-scan), but anonymous pipe:[inode] fds carry no name - "
              "that part is runtime-only: hook readdir/readlink on /proc/self/fd."),
    dict(id="timing-hook-check", fix="runtime",
         what="measure wall-clock latency of a hooked function or a syscall and "
              "compare against a known-fast baseline",
         how="Interceptor trampolines and especially Stalker add measurable "
             "overhead; a function that suddenly takes N times longer implies a hook",
         note="Not a string. Minimise hook count, avoid Stalker on hot paths, or "
              "hook the clock source (clock_gettime / System.nanoTime) the check "
              "reads so the delta disappears."),
    dict(id="java-layer-gates", fix="runtime",
         what="RootBeer, jail-monkey, DexGuard, SafetyNet/Play Integrity",
         how="Java-side checks that gate the app before any native probe",
         note="Pure Frida-script territory - chain the Java-side hooks at "
              "runtime (jail-monkey -> RootBeer -> any native libtoolChecker.so)."),
]

# --------------------------------------------------------------------------
# Fingerprintable tokens inside frida-server. Tiers:
#   safe       - rewritten by default; cosmetic, or a path/filename that is
#                renamed consistently everywhere it appears
#   signature  - --patch-signatures; in-process memory-scan markers that do not
#                cross the wire to the client
#   rpc        - --patch-rpc; breaks script.exports / rpc.exports
#   aggressive - --aggressive; catches leftovers, real chance of breakage
# `functional` marks a token the binary resolves at runtime, so every occurrence
# must map to the same replacement (the patcher guarantees this).
# --------------------------------------------------------------------------

PATTERNS = [
    (b"re.frida.server", "safe", True, "agent/helper temp dir under /data/local/tmp"),
    (b"frida-gadget", "safe", False, "gadget identity string"),
    (b"frida-portal", "safe", False, "portal binary name"),
    (b"frida-server", "safe", False, "server identity / usage text"),
    (b"frida-helper", "safe", True, "helper binary name (32/64 variants)"),
    (b"frida-inject", "safe", False, "injector binary name"),
    (b"pool-spawner", "safe", False, "thread name"),
    (b"gum-js-loop", "safe", False, "thread name (JS runtime loop)"),
    (b"frida-agent", "safe", True, "agent .so filename (covers -32/-64 variants)"),
    (b"pool-frida", "safe", False, "thread name"),
    (b"linjector", "safe", True, "injector unix socket / helper name"),
    (b"LIBFRIDA", "safe", False, "in-memory marker string"),
    (b"libfrida", "safe", False, "in-memory marker string (lowercase variant)"),
    (b"gmain\x00", "safe", False, "glib main-loop thread name (null-bounded)"),
    (b"gdbus\x00", "safe", False, "glib dbus thread name (null-bounded)"),
    (b"frida-main-loop", "safe", False, "thread/GSource name (main loop)"),
    (b"frida-eternal-agent", "safe", False, "thread name (eternal agent) -> comm 'frida-eternal-a'"),
    (b"frida-generate-certificate", "safe", False, "thread name (TLS cert-gen) -> comm 'frida-generate-'"),
    # Standalone (null-bounded) "frida" = the prgname GLib feeds into "pool-%s",
    # which is why a `pool-frida` worker thread appears in the target even though
    # the literal "pool-frida" is never in the binary. Null-bounding keeps this
    # from matching substrings like "libfrida" / "re.frida.server".
    (b"\x00frida\x00", "safe", True, "bare 'frida' prgname -> GLib pool-%s (the pool-frida thread)"),

    (b"FridaScriptEngine", "signature", False, "script engine identity, lives in the agent"),
    (b"frida/runtime/", "signature", False, "JS runtime sourcemap paths in the agent"),
    (b"frida-gum", "signature", False, "gum sourcemap paths in the agent"),
    (b"GumScript", "signature", False, "gum script identity"),
    (b"GumInterceptor", "signature", False, "gum interceptor identity (in-memory marker)"),

    (b"frida:rpc", "rpc", True, "RPC message tag - client and agent must agree"),

    (b"frida", "aggressive", False, "bare leftovers: symbol names, frida.Error.* "
                                    "wire strings, the Frida JS global"),
]

# Which fingerprint tokens each binary-fixable detection actually depends on.
# Drives the coverage report: a vector is only "covered" when every indicator
# token present in THIS build was patched; one left intact downgrades it to
# "partial" and names the flag that would finish it. Tokens must match PATTERNS
# byte-for-byte (including the null boundaries on gmain/gdbus/frida).
DETECTION_TOKENS = {
    "proc-maps-scan":        [b"frida-agent", b"re.frida.server", b"linjector"],
    "thread-name-scan":      [b"gmain\x00", b"gdbus\x00", b"gum-js-loop",
                              b"pool-spawner", b"\x00frida\x00", b"frida-main-loop",
                              b"frida-eternal-agent", b"frida-generate-certificate"],
    "process-scan":          [b"frida-server", b"frida-helper", b"frida-inject",
                              b"linjector"],
    "file-artifact-scan":    [b"re.frida.server", b"frida-agent"],
    "unix-socket-scan":      [b"linjector"],
    "memory-signature-scan": [b"LIBFRIDA", b"libfrida", b"FridaScriptEngine",
                              b"GumScript", b"GumInterceptor", b"frida-gum",
                              b"frida/runtime/"],
}
DETECTION_SCAN_TOKENS = {t for toks in DETECTION_TOKENS.values() for t in toks}

E_MACHINE = {0x03: "x86", 0x28: "arm", 0x3E: "x86_64", 0xB7: "arm64"}

# The four architectures frida publishes an android frida-server for.
# "arm" is 32-bit ARM (armeabi-v7a), "arm64" is aarch64 (arm64-v8a).
FRIDA_ANDROID_ARCHES = ("arm", "arm64", "x86", "x86_64")

FRIDA_RELEASE_URL = ("https://github.com/frida/frida/releases/download/"
                     "{ver}/frida-server-{ver}-android-{arch}.xz")

DEFAULT_CONTROL_PORT = 27042
# frida-server builds this default into library code (parse_cluster_address) but
# NEVER binds a cluster listener - it creates one CONTROL WebService - so there
# is no cluster port to move: 16.6.1 .text holds two 27042 immediates, two
# 27052 immediates and none for 27043. Documentation only - nothing patches it.
DEFAULT_CLUSTER_PORT = 27052
# Ports a detector probes for Frida. Never hand one of these out as the moved
# control port - the whole point of --patch-port / -l is a non-default port.
# 27043 stays in the list because legacy detectors still probe it even though
# no Frida build binds it.
FRIDA_PROBED_PORTS = (27042, 27043, 27052)
# A moved port keeps 5 digits, so the ASCII literal keeps its length.
PORT_MIN, PORT_MAX = 10000, 65534


# --------------------------------------------------------------------------
# Minimal ELF reader - we only need arch and the .text bounds.
# --------------------------------------------------------------------------

class ElfInfo:
    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF":
            raise ValueError("not an ELF file (bad magic)")
        self.is64 = data[4] == 2
        self.end = "<" if data[5] == 1 else ">"
        self.machine = struct.unpack_from(self.end + "H", data, 0x12)[0]
        self.arch = E_MACHINE.get(self.machine, "unknown-0x%x" % self.machine)
        self.text = self._find_text(data)

    def _find_text(self, data: bytes):
        try:
            e = self.end
            if self.is64:
                shoff = struct.unpack_from(e + "Q", data, 0x28)[0]
                shent, shnum, shstr = struct.unpack_from(e + "HHH", data, 0x3A)
                off_field, size_field = 0x18, 0x20
                fmt = e + "Q"
            else:
                shoff = struct.unpack_from(e + "I", data, 0x20)[0]
                shent, shnum, shstr = struct.unpack_from(e + "HHH", data, 0x2E)
                off_field, size_field = 0x10, 0x14
                fmt = e + "I"
            if not shoff or not shnum:
                return None

            def sect(i):
                base = shoff + i * shent
                name = struct.unpack_from(e + "I", data, base)[0]
                off = struct.unpack_from(fmt, data, base + off_field)[0]
                size = struct.unpack_from(fmt, data, base + size_field)[0]
                return name, off, size

            _, stroff, strsize = sect(shstr)
            strtab = data[stroff:stroff + strsize]
            for i in range(shnum):
                name, off, size = sect(i)
                nm = strtab[name:strtab.find(b"\x00", name)]
                if nm == b".text":
                    return (off, off + size)
        except Exception:
            pass
        return None


# --------------------------------------------------------------------------
# Protected regions - the string rewriter must NEVER touch these.
#
# frida-server embeds one frida-agent .so PER architecture. The string tokens
# we rename also occur inside those embedded agents: in .rodata (harmless data)
# but also in .dynstr / .dynsym / .gnu.hash and even .text. Renaming a symbol
# name in an agent's .dynstr without rebuilding its GNU hash table breaks that
# agent's symbol resolution at load time - and since the agent is only mmap'd
# into the target during SPAWN, the result is exactly: `frida-ps` works, but
# `-f` dies with "bootstrapper crashed with signal 11". So we carve out every
# symbol/hash/reloc/executable section, in the main binary and every embedded
# ELF, and skip any string hit that overlaps one. (Port immediates are handled
# separately and are opcode-anchored, so they are unaffected by this.)
# --------------------------------------------------------------------------

SHF_EXECINSTR = 0x4
SHT_PROGBITS = 1
SHT_NOBITS = 8
FATAL_SECTIONS = {
    ".dynstr", ".dynsym", ".symtab", ".strtab", ".gnu.hash", ".hash",
    ".gnu.version", ".gnu.version_r", ".gnu.version_d",
    ".rela.dyn", ".rela.plt", ".rel.dyn", ".rel.plt",
    ".plt", ".plt.got", ".plt.sec", ".got", ".got.plt",
    ".init", ".fini", ".init_array", ".fini_array",
}


def iter_elf_sections(data: bytes, base: int):
    """[(name, sh_type, flags, abs_off, size)] for the ELF whose header is at
    `base`. Tolerant: returns [] on anything that does not parse cleanly."""
    try:
        if data[base:base + 4] != b"\x7fELF":
            return []
        is64 = data[base + 4] == 2
        e = "<" if data[base + 5] == 1 else ">"
        if is64:
            shoff = struct.unpack_from(e + "Q", data, base + 0x28)[0]
            shent, shnum, shstr = struct.unpack_from(e + "HHH", data, base + 0x3A)
            flag_o, off_o, size_o, W = 0x08, 0x18, 0x20, e + "Q"
        else:
            shoff = struct.unpack_from(e + "I", data, base + 0x20)[0]
            shent, shnum, shstr = struct.unpack_from(e + "HHH", data, base + 0x2E)
            flag_o, off_o, size_o, W = 0x08, 0x10, 0x14, e + "I"
        if not shoff or not shnum or shstr >= shnum:
            return []

        def field(i, o, f):
            return struct.unpack_from(f, data, base + shoff + i * shent + o)[0]

        stroff = field(shstr, off_o, W)
        out = []
        for i in range(shnum):
            nname = struct.unpack_from(e + "I", data, base + shoff + i * shent)[0]
            styp = struct.unpack_from(e + "I", data, base + shoff + i * shent + 4)[0]
            fl = field(i, flag_o, W)
            off = field(i, off_o, W)
            size = field(i, size_o, W)
            z = data.find(b"\x00", base + stroff + nname)
            nm = data[base + stroff + nname:z].decode("latin1", "replace")
            out.append((nm, styp, fl, base + off, size))
        return out
    except Exception:
        return []


def _elf_header_sane(data: bytes, o: int) -> bool:
    """Reject a coincidental `\\x7fELF` whose program/section header tables fall
    outside the file. Without this, a stray magic inside agent data could parse
    as an 'embedded ELF' and manufacture a bogus oversized protected hole (which
    could then expose a real agent's symbol/hash tables and break spawn)."""
    try:
        is64 = data[o + 4] == 2
        e = "<" if data[o + 5] == 1 else ">"
        if is64:
            phoff = struct.unpack_from(e + "Q", data, o + 0x20)[0]
            shoff = struct.unpack_from(e + "Q", data, o + 0x28)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, o + 0x36)
            shentsize, shnum = struct.unpack_from(e + "HH", data, o + 0x3A)
        else:
            phoff = struct.unpack_from(e + "I", data, o + 0x1C)[0]
            shoff = struct.unpack_from(e + "I", data, o + 0x20)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, o + 0x2A)
            shentsize, shnum = struct.unpack_from(e + "HH", data, o + 0x2E)
        n = len(data)
        if shoff and o + shoff + shnum * shentsize > n:
            return False
        if phoff and o + phoff + phnum * phentsize > n:
            return False
        return True
    except Exception:
        return False


def find_embedded_elf_bases(data: bytes):
    """Every real ELF header in the file: offset 0 plus each embedded agent /
    helper. A bare `\\x7fELF` byte run is not enough - we also require a valid
    class, data-encoding, a known e_machine, and in-bounds header tables, so a
    coincidental magic inside some blob does not manufacture a bogus (and
    over-broad) protected range."""
    bases = [0]
    o = data.find(b"\x7fELF", 1)
    while o >= 0:
        try:
            if (data[o + 4] in (1, 2) and data[o + 5] in (1, 2)
                    and struct.unpack_from(
                        ("<" if data[o + 5] == 1 else ">") + "H", data, o + 0x12
                    )[0] in E_MACHINE
                    and _elf_header_sane(data, o)):
                bases.append(o)
        except Exception:
            pass
        o = data.find(b"\x7fELF", o + 1)
    return bases


def _merge(rs):
    rs = sorted(rs)
    out = []
    for s, e in rs:
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _subtract(ranges, holes):
    """ranges minus holes (both lists of [start, end))."""
    holes = _merge(holes)
    out = []
    for s, e in ranges:
        segs = [(s, e)]
        for hs, he in holes:
            if he <= s or hs >= e:
                continue
            nxt = []
            for x, y in segs:
                if he <= x or hs >= y:
                    nxt.append((x, y))
                else:
                    if x < hs:
                        nxt.append((x, hs))
                    if he < y:
                        nxt.append((he, y))
            segs = nxt
        out.extend(segs)
    return _merge(out)


def protected_ranges(data: bytes):
    """Merged, sorted [start, end) byte ranges the string rewriter must avoid.

    frida-server's main .text is ~100 MB and the embedded per-arch agents live
    *inside* that file range, so simply protecting .text would freeze the agents
    whole - including their .rodata, where the thread-name literals the TARGET
    reads (gmain/gdbus/gum-js-loop) live. So we protect every ELF's fatal + exec
    sections, then re-open each embedded agent's non-fatal data (.rodata/.data):
    those string edits are length-preserving and touch no symbol/hash/code, so
    they keep spawn working while still de-fingerprinting the injected agent.
    """
    prot, holes, agent_fatal = [], [], []
    for b in find_embedded_elf_bases(data):
        for nm, styp, fl, off, size in iter_elf_sections(data, b):
            if not size:
                continue
            if (fl & SHF_EXECINSTR) or nm in FATAL_SECTIONS:
                prot.append((off, off + size))          # code / symtab / hash
                if b != 0:
                    agent_fatal.append((off, off + size))
            elif b != 0 and styp == SHT_PROGBITS:
                holes.append((off, off + size))         # agent .rodata/.data
    # Re-open agent PROGBITS data, then re-protect agent fatal sections on top,
    # so a mis-sized hole can never expose a symbol/hash/reloc/code region.
    return _merge(_subtract(_merge(prot), holes) + agent_fatal)


# --------------------------------------------------------------------------
# Never-touch ranges - byte spans the string rewriter must leave alone even
# though a token (today only the bare `frida` of --aggressive) matches inside
# them, because the bytes are integrity-checked or resolved by name at load
# time. Verified against frida-core 16.6.1 and 17.27.4:
#
#   * V8 startup-snapshot version string "<x.y.z>-frida": the snapshot is
#     adler32-checksummed and V8 FATALs on a mismatch. On frida <=17.5 the
#     system_server agent boots V8 at server start, so a corrupted snapshot
#     soft-reboots the DEVICE, not just `--runtime=v8`. The version string is
#     the ONLY token that lands inside the checksummed blob, so protecting the
#     literal is enough to keep every checksum valid.
#   * V8 embedder string "-frida": fed to V8 CheckVersion; same FATAL.
#   * frida_agent_main: the agent entrypoint. The injector dlsym()s this exact
#     string out of the server's own .rodata; the agents' .dynstr copies are
#     already protected, so renaming only the server copy (what --aggressive
#     does) makes EVERY attach/spawn fail with a dlsym error. Renaming it
#     safely means renaming all copies together: iOS has --patch-exports for
#     that; on Android the agents' copies sit in protected tables, so it stays.
#   * frida_zymbiote_* and "/frida-zymbiote-000...": the 17.6+ zygote payload.
#     Four of six copies live in protected .payload sections and the server
#     assert()s on a mismatch, so a partial rename aborts the server at startup.
#
# These are additional to protected_ranges(); a hit overlapping one is skipped
# exactly like a symbol/hash/code hit.
# --------------------------------------------------------------------------

NEVER_TOUCH_PATTERNS = [
    # V8 snapshot version string "<x.y.z>-frida". NOT NUL-anchored on the left:
    # it sits in a char[64] field right after the u32 checksum, so the preceding
    # byte is a checksum byte, not NUL. Trailing NUL only. (Also harmlessly
    # matches TinyCC's 0.9.27-frida.)
    rb"\d+\.\d+\.\d+-frida\x00",
    rb"\x00-frida\x00",                 # V8 embedder string (standalone literal)
    rb"frida_agent_main",              # agent entrypoint, dlsym'd by name
    rb"frida_zymbiote_\w+",            # 17.6+ zymbiote patch symbols
    rb"/frida-zymbiote-0+",            # 17.6+ zymbiote socket placeholder
]


def never_touch_ranges(data: bytes):
    """Merged [start, end) spans the string rewriter must never write to (see
    the comment above for why each one is fatal to edit)."""
    out = []
    for pat in NEVER_TOUCH_PATTERNS:
        for m in re.finditer(pat, data):
            out.append((m.start(), m.end()))
    return _merge(out)


def overlaps_protected(ranges, starts, off: int, length: int) -> bool:
    """True if [off, off+length) intersects any protected range."""
    if not ranges:
        return False
    i = bisect.bisect_right(starts, off + length - 1) - 1
    for j in (i, i + 1):
        if 0 <= j < len(ranges):
            s, en = ranges[j]
            if off < en and off + length > s:
                return True
    return False


def elf_on_file_extent(data: bytes, base: int):
    """(base, end) covering the entire on-file image of the ELF at `base`:
    header + program headers + sections + section-header table. None if it does
    not parse cleanly. Used to fence the port-immediate rewrite out of the
    embedded agents, whose code lives inside the main binary's .text."""
    try:
        if data[base:base + 4] != b"\x7fELF":
            return None
        is64 = data[base + 4] == 2
        e = "<" if data[base + 5] == 1 else ">"
        end = base + (64 if is64 else 52)
        if is64:
            phoff = struct.unpack_from(e + "Q", data, base + 0x20)[0]
            shoff = struct.unpack_from(e + "Q", data, base + 0x28)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, base + 0x36)
            shentsize, shnum = struct.unpack_from(e + "HH", data, base + 0x3A)
            W, p_off_o, p_fsz_o = e + "Q", 0x08, 0x20
        else:
            phoff = struct.unpack_from(e + "I", data, base + 0x1C)[0]
            shoff = struct.unpack_from(e + "I", data, base + 0x20)[0]
            phentsize, phnum = struct.unpack_from(e + "HH", data, base + 0x2A)
            shentsize, shnum = struct.unpack_from(e + "HH", data, base + 0x2E)
            W, p_off_o, p_fsz_o = e + "I", 0x04, 0x10
        if phoff and phnum:
            end = max(end, base + phoff + phnum * phentsize)
            for k in range(phnum):
                ph = base + phoff + k * phentsize
                p_off = struct.unpack_from(W, data, ph + p_off_o)[0]
                p_fsz = struct.unpack_from(W, data, ph + p_fsz_o)[0]
                end = max(end, base + p_off + p_fsz)
        if shoff and shnum:
            end = max(end, base + shoff + shnum * shentsize)
        for _nm, styp, _fl, off, size in iter_elf_sections(data, base):
            if styp == SHT_NOBITS:       # .bss: has a file offset but no file
                continue                 # bytes; counting it overshoots the image
            end = max(end, off + size)
        return (base, min(end, len(data)))
    except Exception:
        return None


def agent_extents(data: bytes):
    """Merged on-file ranges of every EMBEDDED ELF (per-arch agents/helpers),
    excluding the main binary at offset 0. The port-immediate rewrite subtracts
    these, so an agent's own code can never be mistaken for a port constant and
    corrupted (which would break spawn)."""
    ext = []
    for b in find_embedded_elf_bases(data):
        if b == 0:
            continue
        r = elf_on_file_extent(data, b)
        if r:
            ext.append(r)
    return _merge(ext)


# --------------------------------------------------------------------------
# Replacement generation - preserve length AND character class, so identifiers
# stay identifiers, filenames stay filenames, and separators survive.
# --------------------------------------------------------------------------

def mutate(token: bytes, rng: random.Random) -> bytes:
    out = bytearray()
    for ch in token.decode("ascii"):
        if ch.islower():
            out += rng.choice(string.ascii_lowercase).encode()
        elif ch.isupper():
            out += rng.choice(string.ascii_uppercase).encode()
        elif ch.isdigit():
            out += rng.choice(string.digits).encode()
        else:
            out += ch.encode()
    return bytes(out)


def make_replacement(token: bytes, rng: random.Random) -> bytes:
    # Never emit something that is itself a signature.
    for _ in range(64):
        cand = mutate(token, rng)
        low = cand.lower()
        if b"frida" not in low and b"gum" not in low and cand != token:
            return cand
    raise RuntimeError("could not generate a clean replacement for %r" % token)


# --------------------------------------------------------------------------
# Port immediates
# --------------------------------------------------------------------------

def port_encodings(arch: str, imm: int):
    """Anchored encodings that materialise `imm` as a constant in code.

    Each entry is (match_pattern, align, label, patch_off, patch_len):
      match_pattern  the exact bytes to search for, INCLUDING the opcode, so a
                     bare data word or an unrelated instruction whose operand
                     merely equals `imm` - e.g. a `call rel32` whose displacement
                     happens to be the port - is never matched.
      patch_off/len  the sub-range of the match to overwrite (the immediate
                     itself), leaving the opcode / prefix bytes untouched.

    RISC arches fold opcode+imm into one 4-byte word, so the whole instruction
    is rewritten (patch_off=0, patch_len=4). x86 opcodes are variable-length, so
    we anchor on the opcode byte and rewrite ONLY the 4 immediate bytes - this is
    what stops the x86 false-positives (call displacements, jump tables, data)
    that a bare value scan produced. The old-port and new-port lists are
    index-aligned, so callers can zip them. Unknown arch -> [] (rely on -l).
    """
    out = []
    imm32 = struct.pack("<I", imm)
    if arch == "arm64":
        # movz/movk w|x, #imm : imm lives in bits [20:5]; rewrite whole insn.
        for base, tag in ((0x52800000, "movz w"), (0xD2800000, "movz x"),
                          (0x72800000, "movk w"), (0xF2800000, "movk x")):
            for rd in range(31):
                out.append((struct.pack("<I", base | (imm << 5) | rd), 4,
                            "%s%d" % (tag, rd), 0, 4))
    elif arch == "arm":
        # 32-bit ARM. Android armeabi-v7a is normally built Thumb-2, but some
        # objects are ARM (A32), so emit BOTH encodings of the 16-bit MOVW.
        # A32 MOVW rd,#imm : cond=AL, whole 4-byte insn, 4-byte aligned.
        for rd in range(15):
            insn = 0xE3000000 | ((imm & 0xF000) << 4) | (rd << 12) | (imm & 0xFFF)
            out.append((struct.pack("<I", insn), 4, "movw(a32) r%d" % rd, 0, 4))
        # Thumb-2 MOVW rd,#imm (T3) : two little-endian halfwords, 2-byte aligned.
        #   imm16 = imm4:i:imm3:imm8 ; hw1 = 11110 i 100100 imm4 ; hw2 = 0 imm3 Rd imm8
        i_bit = (imm >> 11) & 1
        imm4 = (imm >> 12) & 0xF
        imm3 = (imm >> 8) & 0x7
        imm8 = imm & 0xFF
        hw1 = 0xF240 | (i_bit << 10) | imm4
        for rd in range(13):            # r0-r12 ; MOVW never targets SP/PC
            hw2 = (imm3 << 12) | (rd << 8) | imm8
            out.append((struct.pack("<HH", hw1, hw2), 2,
                        "movw(t2) r%d" % rd, 0, 4))
    elif arch in ("x86", "x86_64"):
        # mov r32, imm32  ==  (B8+rd) imm32 : anchor on opcode, rewrite the imm.
        regs = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
        for rd, name in enumerate(regs):
            out.append((bytes([0xB8 + rd]) + imm32, 1, "mov %s" % name, 1, 4))
        # REX.B + mov r32, imm32  ==  (41 B8+rd) imm32 : r8d..r15d.
        for rd in range(8):
            out.append((bytes([0x41, 0xB8 + rd]) + imm32, 1,
                        "mov r%dd" % (8 + rd), 2, 4))
    # any other arch -> [] : skip immediate patching; the -l flag moves the port.
    return out


def disp(tok: bytes) -> str:
    """Printable form of a token/replacement (some carry null-byte boundaries)."""
    return tok.decode("ascii", "replace").replace("\x00", "\\0")


def find_all(data: bytes, needle: bytes):
    """Offsets of every (overlapping) occurrence of `needle`."""
    hits, start = [], 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            return hits
        hits.append(i)
        start = i + 1


# --------------------------------------------------------------------------
# Load / report helpers
# --------------------------------------------------------------------------

def _stream_to(r, path: str, have: int, total: int) -> None:
    """Append the response body to `path`, with a progress line on a tty.
    Raises on a short read so the caller keeps the .part for a resume."""
    tty = sys.stderr.isatty()
    t0 = last = time.monotonic()
    got = 0
    try:
        with open(path, "ab" if have else "wb") as fh:
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                fh.write(chunk)
                got += len(chunk)
                now = time.monotonic()
                if tty and now - last >= 0.5:
                    last = now
                    rate = got / max(now - t0, 1e-6)
                    done = have + got
                    tail = ("/%.1f MB %3d%%  eta %ds"
                            % (total / 1e6, 100 * done // total,
                               (total - done) / rate) if total else " MB")
                    sys.stderr.write("\r    %.1f%s  %d KB/s   "
                                     % (done / 1e6, tail, rate / 1024))
                    sys.stderr.flush()
    finally:
        if tty:                     # end the progress line, even on Ctrl-C
            sys.stderr.write("\n")
    if total and have + got != total:
        raise RuntimeError("short read: %d of %d bytes" % (have + got, total))


def fetch_server(version: str, arch: str) -> str:
    """Download the stock Android frida-server for `version`/`arch` from GitHub
    releases into the current directory and return the local .xz path."""
    if arch not in FRIDA_ANDROID_ARCHES:
        raise ValueError("arch must be one of %s (got %r)"
                         % (", ".join(FRIDA_ANDROID_ARCHES), arch))
    return download_asset(FRIDA_RELEASE_URL.format(ver=version, arch=arch))


def download_asset(url: str, dest_dir: str = ".") -> str:
    """Resumable, size-checked download of one release asset.

    Streams into <name>.part and renames only once the byte count matches, so an
    interrupted run never leaves a truncated file under the real name. A re-run
    resumes the .part with an HTTP Range request, and an already-complete
    download (same size as the release asset) is reused instead of re-fetched."""
    dest = os.path.join(dest_dir, os.path.basename(url))
    part = dest + ".part"
    have = os.path.getsize(part) if os.path.isfile(part) else 0
    headers = {"User-Agent": "fridapatch"}
    if have:
        headers["Range"] = "bytes=%d-" % have
    print("[*] fetching %s" % url)
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            if have and r.status != 206:
                have = 0                    # server ignored Range: start over
            total = have + int(r.headers.get("Content-Length") or 0)
            if total and os.path.isfile(dest) and os.path.getsize(dest) == total:
                print("[+] already downloaded, reusing %s (%d bytes)" % (dest, total))
                return dest
            if have:
                print("    resuming %s at %d of %d bytes" % (part, have, total))
            _stream_to(r, part, have, total)
    except urllib.error.HTTPError as exc:
        if exc.code == 416 and have:
            # 416 = nothing past `have`: whole only if have == the asset size
            m = re.match(r"bytes \*/(\d+)", exc.headers.get("Content-Range") or "")
            if not (m and int(m.group(1)) == have):
                os.remove(part)
                print("    %s does not match the release asset - deleted, "
                      "downloading again" % part)
                return download_asset(url, dest_dir)
        else:
            hint = (" - check the version/arch; that release asset does not exist"
                    if exc.code == 404 else "")
            raise RuntimeError("download failed: HTTP %s%s" % (exc.code, hint))
    except KeyboardInterrupt:
        if os.path.isfile(part):
            print("\n[!] partial kept at %s - re-run the same command to resume" % part,
                  file=sys.stderr)
        raise
    except Exception as exc:
        kept = (" - partial kept at %s, re-run the same command to resume" % part
                if os.path.isfile(part) else "")
        raise RuntimeError("download failed: %s%s" % (exc, kept))
    os.replace(part, dest)
    print("[+] saved %s (%d bytes)" % (dest, os.path.getsize(dest)))
    return dest


def load_binary(path: str) -> bytes:
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw[:6] == b"\xfd7zXZ\x00" or path.endswith(".xz"):
        print("[*] input is xz-compressed, decompressing in memory")
        try:
            raw = lzma.decompress(raw)
        except (lzma.LZMAError, EOFError) as exc:
            raise ValueError("%s is a truncated or corrupt .xz (%s) - an "
                             "interrupted download? Delete it and fetch again."
                             % (path, exc))
    return raw


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def print_catalog(title, catalog, footer):
    """Print a detection catalog; footer = [(fix kind, summary text)]."""
    tags = {"binary": "[BINARY]", "package": "[PACKAGE]", "runtime": "[RUNTIME]"}
    print("\n%s\n" % title)
    width = max(len(d["id"]) for d in catalog)
    for d in catalog:
        print("  %-9s %-*s  %s" % (tags[d["fix"]], width, d["id"], d["what"]))
        print("  %-9s %-*s  how : %s" % ("", width, "", d["how"]))
        print("  %-9s %-*s  fix : %s\n" % ("", width, "", d["note"]))
    for kind, text in footer:
        print("  %-9s %d checks - %s" % (tags[kind], sum(1 for d in catalog
                                                       if d["fix"] == kind), text))
    print()


def print_detections():
    print_catalog("Anti-Frida checks an APK can implement, and what mitigates each",
                  DETECTIONS,
                  [("binary", "handled by this script."),
                   ("runtime", "need a Frida-side hook; patching the server cannot help.")])


# Generic substrings counted after patching (informational; most are harmless).
RESIDUAL_PROBES = (b"frida", b"Frida", b"FRIDA", b"gum_", b"Gum")

# Which flag enables each optional pattern tier (for the coverage report).
TIER_FLAG = {"signature": "--patch-signatures", "rpc": "--patch-rpc",
             "aggressive": "--aggressive"}


def token_coverage(det_tokens, found_tokens, patched_tokens, token_tier) -> str:
    """Coverage of one string-based detection: 'covered' only when every one of
    its tokens present in THIS build was patched; otherwise name the flag that
    would finish it."""
    present = [t for t in det_tokens if t in found_tokens]
    if not present:
        return "no matching indicators in this build"
    missing = [t for t in present if t not in patched_tokens]
    if not missing:
        return "covered"
    flags = sorted({TIER_FLAG[token_tier[t]] for t in missing
                    if token_tier.get(t) in TIER_FLAG})
    done = len(present) - len(missing)
    return ("partial (%d/%d) - enable %s" % (done, len(present), ", ".join(flags))
            if flags else "partial (%d/%d) - --kept token(s) remain" % (done, len(present)))


def finish_check(args, ok):
    """None to go on and write; else the exit code (--check, or a failed check)."""
    if args.check:
        print("\n[*] --check: nothing written (%s)."
              % ("verification OK" if ok else "VERIFICATION FAILED"))
        return 0 if ok else 1
    if not ok:
        print("\n[!] verification failed - not writing output.", file=sys.stderr)
        return 1
    return None


# ==========================================================================
# iOS - frida-server .deb (rootless / rootful / roothide), frida-agent.dylib,
# and FridaGadget.dylib. Same length-preserving string engine as the ELF path,
# plus a Mach-O layout model, an ad-hoc code-signature re-hash, and a .deb
# rewriter that renames every on-disk artifact consistently with the binary.
#
# Verified on device: iPhone XR, iOS 15.0.2, Dopamine 2.x (rootless), against
# stock and patched frida-server 17.32.1 (and offline against 16.1.10/16.7.19).
# ==========================================================================

# --fetch VERSION --arch <one of these> downloads the matching iOS asset.
IOS_ARCHES = {
    "ios-rootless": "iphoneos-arm64",   # Dopamine / palera1n rootless / XinaA15: /var/jb
    "ios-rootful": "iphoneos-arm",      # checkra1n, unc0ver, Taurine, palera1n rootful
    "ios-roothide": "iphoneos-arm64e",  # roothide Dopamine (frida 17.x publishes it)
    "ios-gadget": "gadget",             # FridaGadget.dylib, for IPA injection (no JB)
}
FRIDA_IOS_DEB_URL = ("https://github.com/frida/frida/releases/download/"
                     "{ver}/frida_{ver}_{debarch}.deb")
FRIDA_IOS_GADGET_URL = ("https://github.com/frida/frida/releases/download/"
                        "{ver}/frida-gadget-{ver}-ios-universal.dylib.gz")
STOCK_IOS_PACKAGES = ("re.frida.server", "re.frida.server64")

# What an iOS app can see of Frida, and what fixes it. "package" = fixed by the
# renamed files / ids this script writes into the .deb (not by binary bytes).
# Observations below are from an in-process detector run inside a sandboxed
# third-party app on the device (see README, "iOS: how this was verified").
IOS_DETECTIONS = [
    dict(id="default-port-probe", fix="binary",
         what="connect() to 127.0.0.1:27042 from inside the app",
         how="the commonest iOS check (IOSSecuritySuite, most RASP SDKs); the "
             "sandbox does not block loopback connects",
         note="--patch-port compiles a new default in; without it the "
              "LaunchDaemon plist is rewritten to pass -l 127.0.0.1:<port>."),
    dict(id="port-sweep-fingerprint", fix="package",
         what="connect to every loopback port, send a WebSocket upgrade for /ws",
         how="frida-server (libsoup) answers 'HTTP/1.1 101 Switching Protocols' on "
             "ANY port it listens on (observed on 17.32.1); --token is only "
             "checked after the upgrade",
         note="--listen-unix: no TCP listener at all (socket in a 0700 dir, host "
              "uses ssh -L). TCP fallback: --ws-origin turns 101 into 403, the "
              "libsoup error pages are always rewritten; add --token."),
    dict(id="thread-name-scan", fix="binary",
         what="task_threads() + pthread_getname_np(): gmain, gdbus, gum-js-loop, "
              "pool-spawner, gum-exception-server, frida-* worker names",
         how="the injected agent's GLib/Gum threads live in the app's own task "
             "and are named with pthread_setname_np. Stock Frida already hides "
             "them from task_threads() called by app code (thread-suspend "
             "monitor) - but that is a visible hook, and PROC_PIDTHREADINFO "
             "still lists them",
         note="Fixed: every literal thread name in the agent is rewritten, "
              "including GLib's 'pool-%d' worker format. Keep the thread-suspend "
              "monitor (no --quiet-tsm) if the app counts threads: with it the "
              "app's task_threads() sees none of them (device-verified)."),
    dict(id="memory-signature-scan", fix="binary",
         what="mach_vm_region() walk + memmem for frida:rpc, FridaScriptEngine, "
              "GumScript, frida-agent, gum-js-loop, frida/runtime/ sourcemaps",
         how="the agent is mapped into anonymous memory in the app. "
             "proc_regionfilename() walks forward to the NEXT file mapping, so a "
             "naive scanner may label it dyld_shared_cache_* and skip it - a "
             "careful one checks the region start and does not",
         note="Safe tier + --patch-signatures clear the markers (17.x: also the "
              "resident-notifier magic left after detach); frida:rpc needs "
              "--patch-rpc (host-side patch too); _frida_agent_main needs "
              "--patch-exports."),
    dict(id="file-artifact-scan", fix="package",
         what="access()/stat() on /var/jb/usr/sbin/frida-server, "
              "/var/jb/usr/lib/frida(-1.0)/, the re.frida.server LaunchDaemon "
              "plist, /var/jb/var/lib/dpkg/info/re.frida.server.list",
         how="all four were visible from a sandboxed app on Dopamine",
         note="Fixed by the .deb rewrite: server name (-n), agent dir+file, "
              "launchd label + plist name and the dpkg package id are all renamed."),
    dict(id="dyld-image-scan", fix="binary",
         what="_dyld_image_count/_dyld_get_image_name for 'frida' / FridaGadget",
         how="catches Frida Gadget and DYLD_INSERT_LIBRARIES-style loads",
         note="frida-server's agent is mapped without dyld and never appears "
              "(verified). For Gadget: rename the dylib file; the install name "
              "FridaGadget is rewritten here."),
    dict(id="process-scan", fix="package",
         what="sysctl(KERN_PROC_ALL) / proc_listpids for frida-server",
         how="blocked for sandboxed apps since iOS 9 - matters for root tooling",
         note="Covered by the -n rename of the server binary."),
    dict(id="anon-exec-memory", fix="runtime",
         what="anonymous (no vnode) r-x regions outside every dyld image "
              "(~29 MB for the 17.x agent)",
         how="GumDarwinMapper maps the agent into mach_vm_allocate()d memory; "
             "check prpo_addr/len from PROC_PIDREGIONPATH, or "
             "mach_vm_region_recurse - a naive proc_regionfilename() reports the "
             "next file's name (e.g. dyld_shared_cache_*)",
         note="Not fixable in the binary. A tweak-injected Gadget is file-backed "
              "instead (trade-off: a dyld image + a file)."),
    dict(id="inline-hook-check", fix="binary",
         what="first instructions of libsystem exports are a Gum redirect "
              "(b / ldr x16|x17 + br|braaz|ret / adrp + br|ret)",
         how="even an EMPTY script hooks exit/_exit/abort (exit monitor), "
             "signal/sigaction (exceptor), task_threads/thread_suspend/"
             "thread_resume (thread-suspend monitor); 17.x also "
             "_dyld_find_unwind_sections and dyld's decDlRefCount",
         note="--quiet-agent makes exceptor:off + exit-monitor:off the agent's "
              "defaults; --quiet-tsm / --quiet-unwind for the rest. dyld "
              "decDlRefCount (17.x) and your own script's hooks remain."),
    dict(id="exception-port-check", fix="binary",
         what="thread_get_exception_ports() on app threads (17.x); "
              "task_get_exception_ports() shows debuggers",
         how="Gum 17.x installs THREAD-level BAD_ACCESS/BAD_INSTRUCTION/ARITHMETIC "
             "ports on every thread that runs a guarded memory access (hook "
             "callbacks reading args included), served by gum-exception-server",
         note="--quiet-agent (exceptor off) removes them and that thread."),
    dict(id="signal-handler-check", fix="binary",
         what="sigaction(sig, NULL, &old) / raw SYS_sigaction shows an anonymous "
              "SIGSEGV/SIGBUS/... handler",
         how="Gum's exceptor installs handlers for ABRT/SEGV/BUS/ILL/FPE/TRAP/SYS; "
             "full mode only virtualises the libc view",
         note="--quiet-agent (exceptor off)."),
    dict(id="debugger-flags", fix="runtime",
         what="sysctl P_TRACED / ptrace(PT_DENY_ATTACH) / getppid() != 1",
         how="classic anti-debug",
         note="Frida does not ptrace on iOS (P_TRACED was false); it only would "
              "with --policy-softener internal - never add that to the plist."),
]

# Token catalog for Mach-O inputs. Same 4-tuple shape as PATTERNS.
IOS_PATTERNS = [
    (b"re.frida.server", "safe", True, "server temp dir (and the .deb's launchd label/dpkg id)"),
    (b"/lib/frida/", "safe", True, "agent dir in the 16.x path /usr/lib/frida/frida-agent.dylib"),
    (b"frida-1.0", "safe", True, "agent dir in the 17.x path /usr/lib/frida-1.0/"),
    (b"frida-agent", "safe", True, "agent dylib filename (+ agent identity)"),
    (b"frida-server", "safe", False, "server identity / usage text / codesign id"),
    (b"frida-helper", "safe", False, "helper identity"),
    (b"frida-gadget", "safe", False, "gadget identity / codesign id"),
    (b"FridaGadget", "safe", False, "gadget install name (LC_ID_DYLIB)"),
    (b"pool-spawner", "safe", False, "thread name"),
    (b"pool-%d", "safe", False, "GLib worker thread-name format -> 'pool-0', 'pool-1'"),
    (b"gum-js-loop", "safe", False, "thread name (JS runtime loop)"),
    (b"gmain\x00", "safe", False, "glib main-loop thread name (null-bounded)"),
    (b"gdbus\x00", "safe", False, "glib dbus thread name (null-bounded)"),
    (b"frida-main-loop", "safe", False, "thread/GSource name"),
    (b"frida-eternal-agent", "safe", False, "thread name"),
    (b"frida-generate-certificate", "safe", False, "thread name (TLS cert-gen)"),
    (b"gum-exception-server", "safe", False, "thread name (17.x) -> 'gum-exception-s'"),
    (b"frida-reclaim", "safe", False, "thread name (17.x temp reclaimer)"),
    (b"\x00frida\x00", "safe", True, "bare 'frida' prgname"),
    (b"frida-XXXXXX", "safe", False, "mkstemp templates (Gum code-segment .dylib, libc-shim tmpfile)"),
    (b".forced-by-frida", "safe", False, "server's ReportCrash agent suffix on every crash log it touches "
                                         "(<app>-<date>.ips.forced-by-frida); writer + reader live in the same JS"),
    (b"LIBFRIDA", "safe", False, "in-memory marker string"),
    (b"libfrida", "safe", False, "in-memory marker string (lowercase variant)"),

    (b"FridaScriptEngine", "signature", False, "script engine identity, lives in the agent"),
    (b"frida/runtime/", "signature", False, "JS runtime sourcemap paths in the agent"),
    (b"frida-gum", "signature", False, "gum sourcemap paths in the agent"),
    (b"GumScript", "signature", False, "gum script identity"),
    (b"GumInterceptor", "signature", False, "gum interceptor identity"),
    (b"FridaAnonymous", "signature", False, "ObjC-bridge auto class/protocol name prefix (objc_copyClassList)"),

    (b"frida:rpc", "rpc", True, "RPC message tag - client and agent must agree"),

    (b"frida", "aggressive", False, "bare leftovers"),
]

# Tokens where only part is renamed: (shared-core key, start, end). Every token
# with the same key gets the SAME core, e.g. 16.x "/lib/frida/" and 17.x
# "frida-1.0" both map the agent dir "frida" to one replacement, which is the
# name the .deb rewrite then gives the directory.
IOS_SPANS = {
    b"/lib/frida/": ("agentdir", 5, 10),
    b"frida-1.0": ("agentdir", 0, 5),
    b"pool-%d": ("poolfmt", 0, 4),      # keep the %d conversion intact
    b"frida-XXXXXX": ("tmpl", 0, 5),    # mkstemp needs the X run
    b".forced-by-frida": ("crashsfx", 11, 16),   # keep '.forced-by-', rename 'frida'
}

# Tokens each binary-fixable detection depends on, looked for in the files that
# end up INSIDE the app (agent, gadget) - the server is never mapped there.
IOS_DETECTION_TOKENS = {
    "thread-name-scan": [b"gmain\x00", b"gdbus\x00", b"gum-js-loop", b"pool-spawner",
                         b"\x00frida\x00", b"frida-main-loop", b"frida-eternal-agent",
                         b"frida-generate-certificate", b"gum-exception-server",
                         b"frida-reclaim", b"pool-%d"],
    "memory-signature-scan": [b"LIBFRIDA", b"libfrida", b"frida-agent",
                              b"FridaScriptEngine", b"GumScript", b"GumInterceptor",
                              b"frida-gum", b"frida/runtime/", b"frida:rpc"],
    "dyld-image-scan": [b"FridaGadget", b"frida-gadget"],
}

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
MH_EXECUTE = 2
LC_ID_DYLIB, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0xD, 0x19, 0x1D
LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_DYLD_EXPORTS_TRIE = 0x22, 0x80000022, 0x80000033
CPU_TYPE_ARM64, CPU_TYPE_X86_64 = 0x0100000C, 0x01000007
CSMAGIC_EMBEDDED_SIGNATURE, CSMAGIC_CODEDIRECTORY = 0xFADE0CC0, 0xFADE0C02
CS_HASHES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}
CSMAGIC_REQUIREMENTS, CSSLOT_REQUIREMENTS = 0xFADE0C01, 2
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSMAGIC_BLOBWRAPPER, CSSLOT_SIGNATURESLOT = 0xFADE0B01, 0x10000   # the CMS signature blob
CS_ADHOC = 0x2                                                    # CodeDirectory flag
MAX_SUPERBLOB_BLOBS = 64       # sanity cap on a superblob's index (real ones hold < 10)

# Mach-O sections whose bytes the string rewriter may edit: only plain data and
# C-string literal sections that carry no instructions. Everything else (code,
# stubs, pointer/fixup tables, unwind/EH data, ObjC metadata, __LINKEDIT with
# its symbol tables, export trie and code signature) is protected.
MACHO_FREE_SECTION_TYPES = {0x0, 0x2}          # S_REGULAR, S_CSTRING_LITERALS
MACHO_INSTR_ATTRS = 0x80000000 | 0x00000400    # PURE_ / SOME_INSTRUCTIONS
MACHO_PROTECT_SECTNAMES = {
    "__unwind_info", "__eh_frame", "__gcc_except_tab", "__cfstring",
    "__auth_ptr", "__auth_got", "__got", "__la_symbol_ptr", "__nl_symbol_ptr",
    "__mod_init_func", "__mod_term_func", "__init_offsets", "__chain_starts",
    "__thread_vars", "__thread_ptrs", "__thread_bss", "__thread_data",
}


class MachOSlice:
    """One 64-bit Mach-O image (a thin file, or one slice of a FAT file). Every
    offset stored here is ABSOLUTE within the file."""

    def __init__(self, data: bytes, base: int, size: int):
        if base + 32 > len(data) or struct.unpack_from("<I", data, base)[0] != MH_MAGIC_64:
            raise ValueError("unsupported Mach-O slice at 0x%x (only 64-bit LE)" % base)
        (self.cputype, self.cpusub, self.filetype, ncmds, sizeofcmds,
         _flags) = struct.unpack_from("<iIIIII", data, base + 4)
        self.base, self.size = base, size
        if base + size > len(data):
            raise ValueError("Mach-O slice at 0x%x runs past the end of the file "
                             "(truncated?)" % base)
        self.lc_end = base + 32 + sizeofcmds
        if self.lc_end > base + size or ncmds > 4096:
            raise ValueError("corrupt Mach-O header at 0x%x" % base)
        self.segments, self.sections = [], []
        self.vmsegs = []        # [(vmaddr, abs file offset, filesize, name)] sans __PAGEZERO
        self.codesig = self.id_dylib = self.exports = None
        c = base + 32
        for _ in range(ncmds):
            cmd, cs = struct.unpack_from("<II", data, c)
            if cs < 8 or cs % 8 or c + cs > self.lc_end:
                raise ValueError("corrupt load command at 0x%x" % c)
            if cmd == LC_SEGMENT_64:
                seg = data[c + 8:c + 24].split(b"\0")[0].decode("latin1")
                vmaddr, _vs, fileoff, filesize = struct.unpack_from("<QQQQ", data, c + 24)
                nsects = struct.unpack_from("<I", data, c + 64)[0]
                if filesize and fileoff + filesize > size:
                    raise ValueError("segment %s of the %s slice runs past the end of "
                                     "the file (truncated?)" % (seg, self.arch))
                self.segments.append((seg, base + fileoff, filesize))
                if seg != "__PAGEZERO":
                    self.vmsegs.append((vmaddr, base + fileoff, filesize, seg))
                for k in range(nsects):
                    so = c + 72 + 80 * k
                    sect = data[so:so + 16].split(b"\0")[0].decode("latin1")
                    _addr, ssize, soff = struct.unpack_from("<QQI", data, so + 32)
                    sflags = struct.unpack_from("<I", data, so + 64)[0]
                    self.sections.append((seg, sect, base + soff if soff else 0,
                                          ssize, sflags))
            elif cmd == LC_CODE_SIGNATURE:
                off, sz = struct.unpack_from("<II", data, c + 8)
                if off + sz > size:
                    raise ValueError("the %s code signature runs past the end of the "
                                     "file (truncated?)" % self.arch)
                self.codesig = (base + off, sz)
            elif cmd == LC_ID_DYLIB:
                no = struct.unpack_from("<I", data, c + 8)[0]
                end = data.find(b"\0", c + no, c + cs)
                self.id_dylib = (c + no, (end if end >= 0 else c + cs) - (c + no))
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                eoff, esz = struct.unpack_from("<II", data, c + 40)
                if esz:
                    self.exports = (base + eoff, esz)
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                eoff, esz = struct.unpack_from("<II", data, c + 8)
                if esz:
                    self.exports = (base + eoff, esz)
            c += cs

    @property
    def arch(self) -> str:
        if self.cputype == CPU_TYPE_ARM64:
            return "arm64e" if (self.cpusub & 0xFF) == 2 else "arm64"
        if self.cputype == CPU_TYPE_X86_64:
            return "x86_64"
        return "cpu-0x%x" % self.cputype

    @property
    def port_arch(self) -> str:
        """port_encodings() arch name: arm64e code is plain AArch64 movz/movk."""
        return {"arm64e": "arm64"}.get(self.arch, self.arch)

    def text_ranges(self):
        return [(off, off + sz) for seg, sect, off, sz, _f in self.sections
                if seg == "__TEXT" and sect == "__text" and off and sz]


def macho_slices(data: bytes):
    """All slices of a thin or FAT Mach-O. Raises ValueError if not Mach-O."""
    if len(data) < 32:
        raise ValueError("file too small to be Mach-O")
    be = struct.unpack_from(">I", data, 0)[0]
    if be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        if not 0 < n <= 32:
            raise ValueError("not a Mach-O FAT file")
        out = []
        for i in range(n):
            if be == FAT_MAGIC:
                _ct, _cs, off, sz, _al = struct.unpack_from(">iIIII", data, 8 + 20 * i)
            else:
                _ct, _cs, off, sz, _al, _r = struct.unpack_from(">iIQQII", data, 8 + 32 * i)
            if off + sz > len(data):
                raise ValueError("FAT slice %d (0x%x+0x%x) runs past the end of the "
                                 "file (truncated?)" % (i, off, sz))
            out.append(MachOSlice(data, off, sz))
        return out
    if struct.unpack_from("<I", data, 0)[0] == MH_MAGIC_64:
        return [MachOSlice(data, 0, len(data))]
    raise ValueError("not a Mach-O file")


def _cd_fields(data, b):
    (_m, length, version, flags, hash_off, ident_off, nspecial, ncode, limit,
     hsize, htype, _plat, page_log) = struct.unpack_from(">IIIIIIIIIBBBB", data, b)
    scatter = struct.unpack_from(">I", data, b + 44)[0] if version >= 0x20100 else 0
    limit64 = struct.unpack_from(">Q", data, b + 56)[0] if version >= 0x20300 else 0
    return dict(length=length, version=version, flags=flags, hash_off=hash_off,
                ident_off=ident_off, nspecial=nspecial, ncode=ncode,
                limit=limit64 or limit, hsize=hsize, htype=htype,
                page=(1 << page_log) if page_log else 0, scatter=scatter)


def code_directories(data, sl: MachOSlice):
    """Absolute offsets of every CodeDirectory blob in the slice's signature."""
    return [boff for _typ, boff, _ln in codesig_blobs(data, sl)
            if struct.unpack_from(">I", data, boff)[0] == CSMAGIC_CODEDIRECTORY]


def codesig_blobs(data, sl: MachOSlice):
    """[(slot type, absolute offset, length)] of every blob in the slice's
    embedded signature superblob."""
    if not sl.codesig:
        return []
    off, size = sl.codesig
    if size < 12 or struct.unpack_from(">I", data, off)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        return []
    out = []
    for i in range(min(struct.unpack_from(">I", data, off + 8)[0], MAX_SUPERBLOB_BLOBS)):
        typ, boff = struct.unpack_from(">II", data, off + 12 + 8 * i)
        if boff + 8 <= size:
            out.append((typ, off + boff, struct.unpack_from(">I", data, off + boff + 4)[0]))
    return out


def cd_identifier_spans(data, sl: MachOSlice):
    """[start, end) of each CodeDirectory's identifier string, plus the same
    identifier inside the designated requirement (`identifier "..."`, op 2 +
    length-prefixed data in the slot-2 requirement set). For an ad-hoc
    signature both are free text that only the special-slot hash covers, and
    codesig_rehash recomputes that - so they are safe to rename (and
    frida-agent-/frida-gadget-<x> is otherwise the most obvious marker left in
    a mapped __LINKEDIT)."""
    out, idents = [], set()
    for b in code_directories(data, sl):
        f = _cd_fields(data, b)
        s = b + f["ident_off"]
        e = data.find(b"\0", s, b + f["length"])
        if e > s:
            out.append((s, e))
            idents.add(bytes(data[s:e]))
    for typ, b, ln in codesig_blobs(data, sl):
        if typ != CSSLOT_REQUIREMENTS or struct.unpack_from(">I", data, b)[0] != CSMAGIC_REQUIREMENTS:
            continue
        for k in range(b + 8, b + ln - 8, 4):
            if struct.unpack_from(">I", data, k)[0] != 2:        # opIdent
                continue
            n = struct.unpack_from(">I", data, k + 4)[0]
            if 0 < n <= 255 and bytes(data[k + 8:k + 8 + n]) in idents:
                out.append((k + 8, k + 8 + n))
    return out


def cdhashes(data, slices):
    """[(arch, cdhash hex)] - the kernel's CDHash per slice: the strongest
    CodeDirectory (sha256 over sha1), hashed whole and truncated to 20 bytes.
    This is what a jailbreak trustcache keys on."""
    out = []
    for sl in slices:
        best = None
        for b in code_directories(data, sl):
            f = _cd_fields(data, b)
            if f["htype"] in CS_HASHES and (best is None or f["htype"] > best[0]):
                algo, _ = CS_HASHES[f["htype"]]
                best = (f["htype"], hashlib.new(algo, bytes(data[b:b + f["length"]])).hexdigest()[:40])
        if best:
            out.append((sl.arch, best[1]))
    return out


def _cd_special_slots(data, sl: MachOSlice, b, f):
    """[(slot offset, digest)] for each special slot of CD `b` whose blob sits
    in this superblob (requirements, entitlements, DER entitlements, ...).
    Slots for files outside the binary (Info.plist, resources) are skipped."""
    algo, hsize = CS_HASHES[f["htype"]]
    out = []
    for typ, boff, ln in codesig_blobs(data, sl):
        if 0 < typ <= f["nspecial"] and typ < CSSLOT_ALTERNATE_CODEDIRECTORIES:
            slot = b + f["hash_off"] - typ * f["hsize"]
            if any(data[slot:slot + f["hsize"]]):            # an all-zero slot is "absent"
                out.append((slot, hashlib.new(algo, bytes(data[boff:boff + ln])).digest()[:hsize]))
    return out


def _cd_code_slots(data, sl: MachOSlice, b, f):
    """Yield (slot offset, digest) for every code page of CodeDirectory `b`,
    hashing each page only when it is reached (see codesig_rehash)."""
    algo, hsize = CS_HASHES[f["htype"]]
    page = f["page"] or f["limit"]
    for i in range(f["ncode"]):
        s = sl.base + i * page
        e = sl.base + min((i + 1) * page, f["limit"])
        yield (b + f["hash_off"] + i * f["hsize"],
               hashlib.new(algo, bytes(data[s:e])).digest()[:hsize])


def codesig_rehash(buf: bytearray, sl: MachOSlice) -> int:
    """Recompute every code-page hash of every CodeDirectory in place. Patches
    are length-preserving, so the signature keeps its size and position; only
    the page hashes (and so the CDHash) change. Special slots are recomputed
    too: the designated requirement carries the (renamed) identifier. Returns
    the number of slots rewritten."""
    changed = 0
    for b in code_directories(buf, sl):
        f = _cd_fields(buf, b)
        if f["scatter"]:
            raise ValueError("scatter code signatures are not supported")
        if f["htype"] not in CS_HASHES:
            raise ValueError("unknown code-signature hash type %d" % f["htype"])
        # Write each slot before hashing the next page. Shipped binaries can carry a
        # stale CD whose codeLimit runs into the signature itself (seen: a SHA-1 CD
        # left over from an earlier signing), so its last pages cover its own slots.
        for slot, dg in itertools.chain(_cd_special_slots(buf, sl, b, f),
                                        _cd_code_slots(buf, sl, b, f)):
            if buf[slot:slot + f["hsize"]] != dg:
                buf[slot:slot + f["hsize"]] = dg
                changed += 1
    return changed


def codesig_cms_len(data, sl: MachOSlice) -> int:
    """Payload length of the slice's CMS signature blob (0 = none or empty,
    i.e. an ad-hoc signature)."""
    for typ, boff, ln in codesig_blobs(data, sl):
        if typ == CSSLOT_SIGNATURESLOT and struct.unpack_from(">I", data, boff)[0] == CSMAGIC_BLOBWRAPPER:
            return max(0, ln - 8)
    return 0


def codesig_make_adhoc(buf: bytearray, sl: MachOSlice) -> bool:
    """Turn a developer-signed slice (Apple CMS over the CodeDirectory, e.g. the
    stock FridaGadget) into an ad-hoc one, in place: set CS_ADHOC in every
    CodeDirectory and empty the CMS blob (length 8, payload zeroed; the
    superblob keeps its size). Patched code can never keep the original CMS,
    and a stale one is a signature that claims to be valid but is not. Call
    before codesig_rehash. Returns True if anything changed."""
    changed = False
    for b in code_directories(buf, sl):
        flags = struct.unpack_from(">I", buf, b + 12)[0]
        if not flags & CS_ADHOC:
            struct.pack_into(">I", buf, b + 12, flags | CS_ADHOC)
            changed = True
    for typ, boff, ln in codesig_blobs(buf, sl):
        if (typ == CSSLOT_SIGNATURESLOT and ln > 8
                and struct.unpack_from(">I", buf, boff)[0] == CSMAGIC_BLOBWRAPPER):
            buf[boff + 8:boff + ln] = bytes(ln - 8)
            struct.pack_into(">I", buf, boff + 4, 8)
            changed = True
    return changed


def codesig_check(data, sl: MachOSlice):
    """[(label, bad_slots, total_slots)] for every CodeDirectory (code pages
    plus the special slots whose blobs are embedded)."""
    out = []
    for b in code_directories(data, sl):
        f = _cd_fields(data, b)
        if f["htype"] not in CS_HASHES:
            out.append(("hash-type-%d" % f["htype"], f["ncode"], f["ncode"]))
            continue
        slots = _cd_special_slots(data, sl, b, f) + list(_cd_code_slots(data, sl, b, f))
        bad = sum(1 for slot, dg in slots if data[slot:slot + f["hsize"]] != dg)
        out.append(("%s%s" % (CS_HASHES[f["htype"]][0], "/20" if f["htype"] == 3 else ""),
                    bad, len(slots)))
    return out


def macho_protected_ranges(data: bytes, slices):
    """[start, end) ranges the string rewriter must not touch (see
    MACHO_FREE_SECTION_TYPES), minus two kinds of deliberate holes that ARE
    safe to rename: the LC_ID_DYLIB install-name string and each ad-hoc
    CodeDirectory identifier."""
    prot, holes = [], []
    for sl in slices:
        prot.append((sl.base, sl.lc_end))                   # header + load cmds
        for seg, sect, off, size, fl in sl.sections:
            if not off or not size:
                continue                                    # zerofill
            if ((fl & MACHO_INSTR_ATTRS) or (fl & 0xFF) not in MACHO_FREE_SECTION_TYPES
                    or sect in MACHO_PROTECT_SECTNAMES or sect.startswith("__objc_")):
                prot.append((off, off + size))
        for seg, off, size in sl.segments:
            if seg == "__LINKEDIT" and size:
                prot.append((off, off + size))
        if sl.codesig:
            prot.append((sl.codesig[0], sl.codesig[0] + sl.codesig[1]))
        if sl.id_dylib:
            holes.append((sl.id_dylib[0], sl.id_dylib[0] + sl.id_dylib[1]))
        holes.extend(cd_identifier_spans(data, sl))
    return _subtract(_merge(prot), holes)


def _uleb(data, p):
    v = shift = 0
    while True:
        b = data[p]
        p += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return v, p


def export_trie_has(data, trie, name: bytes) -> bool:
    """Walk a dyld export trie for `name` (with its leading underscore)."""
    start, size = trie
    node, i = 0, 0
    for _ in range(4096):
        if node >= size:
            return False
        p = start + node
        tsize, p = _uleb(data, p)
        if i == len(name):
            return tsize > 0
        p += tsize
        nchild = data[p]
        p += 1
        for _c in range(nchild):
            e = data.index(b"\0", p)
            edge = data[p:e]
            child, p = _uleb(data, e + 1)
            if edge and name.startswith(edge, i):
                node, i = child, i + len(edge)
                break
        else:
            return False
    return False


def _gunzip_or_unxz(raw: bytes) -> bytes:
    try:
        if raw[:2] == b"\x1f\x8b":
            return gzip.decompress(raw)
        if raw[:6] == b"\xfd7zXZ\x00":
            return lzma.decompress(raw)
    except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise ValueError("truncated or corrupt .gz/.xz (%s) - an interrupted "
                         "download? Delete it and fetch again." % exc)
    return raw


def _zstd_decompress(blob: bytes) -> bytes:
    try:
        from compression import zstd          # Python 3.14+
        return zstd.decompress(blob)
    except ImportError:
        pass
    try:
        return subprocess.run(["zstd", "-dc"], input=blob, capture_output=True,
                              check=True).stdout
    except OSError:
        raise ValueError("this .deb uses zstd: install the `zstd` tool or use "
                         "Python 3.14+")
    except subprocess.CalledProcessError as exc:
        raise ValueError("corrupt zstd data in the .deb (%s)"
                         % exc.stderr.decode(errors="replace").strip())


def sniff_path(path: str) -> str:
    """Classify a file from its first bytes, decompressing only a prefix of a
    .gz/.xz: 'elf', 'deb', 'macho' or 'unknown'."""
    with open(path, "rb") as fh:
        head = fh.read(1 << 16)
    try:
        if head[:2] == b"\x1f\x8b":
            head = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(head, 4096)
        elif head[:6] == b"\xfd7zXZ\x00":
            head = lzma.LZMADecompressor().decompress(head, max_length=4096)
    except (zlib.error, lzma.LZMAError, EOFError):
        return "unknown"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:8] == b"!<arch>\n":
        return "deb"
    if len(head) >= 8 and (struct.unpack_from(">I", head, 0)[0] in (FAT_MAGIC, FAT_MAGIC_64)
                           or struct.unpack_from("<I", head, 0)[0] == MH_MAGIC_64):
        return "macho"
    return "unknown"


class Deb:
    """A .deb as ar(debian-binary, control.tar.*, data.tar.*) with both tars
    loaded into memory. Rebuilt with xz-compressed GNU tars, which every
    jailbreak dpkg reads."""

    def __init__(self, raw: bytes):
        if raw[:8] != b"!<arch>\n":
            raise ValueError("not a .deb (missing ar magic)")
        o, self.members, self.mtime = 8, [], 0
        while o + 60 <= len(raw):
            hdr = raw[o:o + 60]
            if hdr[58:60] != b"`\n":
                raise ValueError("corrupt .deb member header at 0x%x" % o)
            name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
            size = int(hdr[48:58].decode().strip())
            try:
                self.mtime = max(self.mtime, int(hdr[16:28].decode().strip() or 0))
            except ValueError:
                pass
            self.members.append((name, raw[o + 60:o + 60 + size]))
            o += 60 + size + (size & 1)
        self.control = self.data = None
        for name, blob in self.members:
            if name.startswith(("control.tar", "data.tar")):
                if name.endswith(".zst"):
                    blob = _zstd_decompress(blob)
                entries = []
                with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
                    for ti in tf.getmembers():
                        body = tf.extractfile(ti).read() if ti.isfile() else None
                        entries.append([ti, body])
                if name.startswith("control.tar"):
                    self.control = entries
                else:
                    self.data = entries
        if self.control is None or self.data is None:
            raise ValueError(".deb has no control.tar / data.tar member")

    @staticmethod
    def _tar(entries) -> bytes:
        bio = io.BytesIO()
        # xz preset 1: ~6x faster than the default 6 for ~10% more size
        with tarfile.open(fileobj=bio, mode="w:xz", format=tarfile.GNU_FORMAT,
                          preset=1) as tf:
            for ti, body in entries:
                if body is not None:
                    ti.size = len(body)
                    tf.addfile(ti, io.BytesIO(body))
                else:
                    tf.addfile(ti)
        return bio.getvalue()

    def pack(self) -> bytes:
        out = bytearray(b"!<arch>\n")
        mtime = self.mtime          # the input's, so a seeded build is byte-reproducible
        for name, blob in (("debian-binary", b"2.0\n"),
                           ("control.tar.xz", self._tar(self.control)),
                           ("data.tar.xz", self._tar(self.data))):
            out += ("%-16s%-12d%-6d%-6d%-8s%-10d`\n"
                    % (name, mtime, 0, 0, "100644", len(blob))).encode()
            out += blob
            if len(blob) & 1:
                out += b"\n"
        return bytes(out)

    def find(self, pred):
        return [e for e in self.data if e[1] is not None and pred(e[0].name)]

    def control_field(self, key: str):
        for ti, body in self.control:
            if os.path.basename(ti.name) == "control" and body is not None:
                for line in body.decode("utf-8", "replace").splitlines():
                    if line.lower().startswith(key.lower() + ":"):
                        return line.split(":", 1)[1].strip()
        return None


# --------------------------------------------------------------------------
# Agent start-option defaults ("quiet agent"). Runner.start() parses the agent
# parameter string "<transport>|exceptor:off|exit-monitor:off|..." into fields
# of its coroutine data and reads each field exactly ONCE afterwards:
#   17.x  ldr w0,[x19,#0x80]; cbz w0; bl gum_exceptor_set_mode (FULL 0/HANDLER_ONLY 1/OFF 2)
#         ldr w8,[x19,#0x88]; cbz w8 -> ExitMonitor            (1 = enabled)
#         ldr w8,[x19,#0x8c]; cbz w8 -> ThreadSuspendMonitor   (1 = enabled)
#         ldr w8,[x19,#0x84]; cbz w8 -> unwind broker          (1 = enabled)
#   16.x  ldr w8,[x19,#0x80]; cbnz w8; bl gum_exceptor_disable  (1 = enabled) + exit, tsm
# Each consumer LDR becomes MOVZ wN,#value (4 bytes), so the agent starts quiet
# whatever the host asks for. Located through the option-name strings, no
# symbols needed; one site per option per slice on 16.1.10/16.5.9/16.7.19/
# 17.32.1, arm64 + arm64e.
# --------------------------------------------------------------------------
IOS_AGENT_OPTION_ANCHORS = (b"exceptor:off", b"exceptor:handler-only", b"exit-monitor:off",
                            b"thread-suspend-monitor:off", b"unwind-broker:off")


# clang puts an ADRP's matching ADD within a few instructions
ADRP_ADD_LOOKAHEAD = 6
# Byte window around the first option-string reference that holds the parser and
# its consumers on 16.1.10 .. 17.32.1. Generous on purpose: every consumer must
# still match EXACTLY once, so a window that is too small fails loudly instead
# of mis-patching.
OPTION_SCAN_BEFORE, OPTION_SCAN_AFTER = 0x400, 0x700


def _seg_va2off(segs, va):
    for sva, fo, fs, _n in segs:
        if sva <= va < sva + fs:
            return fo + (va - sva)
    return None


def _seg_off2va(segs, off):
    for sva, fo, fs, _n in segs:
        if fo <= off < fo + fs:
            return sva + (off - fo)
    return None


def _sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def ios_agent_option_sites(data, sl):
    """(flavor, {anchor: (file_off, va, rd, old_word)}) of the start-option
    consumers in one agent slice; ValueError if the pattern is not recognised.
    flavor: '17.x-mode' (exceptor field is a GumExceptorMode) or '16.x-bool'."""
    segs = sl.vmsegs
    raw = bytes(data)
    anchors = {}
    for a in IOS_AGENT_OPTION_ANCHORS:
        h = raw.find(b"\0" + a + b"\0", sl.base, sl.base + sl.size)
        if h >= 0:
            anchors[_seg_off2va(segs, h + 1)] = a
    if b"exceptor:off" not in anchors.values():
        raise ValueError("option strings not found (not a frida-agent?)")
    text = sl.text_ranges()
    if not text:
        raise ValueError("no __TEXT,__text")
    toff, tend = text[0]
    tsz = tend - toff
    tva = _seg_off2va(segs, toff)
    words = struct.unpack_from("<%dI" % (tsz // 4), raw, toff)
    pages = {t & ~0xFFF for t in anchors}
    reg_of, first = {}, None
    for i, w in enumerate(words):                                  # ADRP+ADD xrefs
        if (w & 0x9F000000) != 0x90000000:
            continue
        pc = tva + 4 * i
        page = (pc & ~0xFFF) + (_sext((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21) << 12)
        if page not in pages:
            continue
        rd = w & 0x1F
        for j in range(i + 1, min(i + 1 + ADRP_ADD_LOOKAHEAD, len(words))):
            a = words[j]
            if (a & 0xFFC00000) == 0x91000000 and ((a >> 5) & 0x1F) == rd:
                tgt = page + ((a >> 10) & 0xFFF)
                if tgt in anchors:
                    reg_of.setdefault(anchors[tgt], set()).add(a & 0x1F)
                    first = pc if first is None else min(first, pc)
                break
    if first is None:
        raise ValueError("no code references to the option strings")
    win = []
    for va in range(first - OPTION_SCAN_BEFORE, first + OPTION_SCAN_AFTER, 4):
        o = _seg_va2off(segs, va)
        if o is not None:
            win.append((va, struct.unpack_from("<I", raw, o)[0]))
    idx = {va: k for k, (va, _w) in enumerate(win)}
    fields = {}
    for k, (va, w) in enumerate(win[:-3]):
        if (w & 0xFFE0FFFF) != 0xAA0003E1:                         # mov x1, xK
            continue
        name = next((n for n, rs in reg_of.items() if ((w >> 16) & 0x1F) in rs), None)
        bl, cb = win[k + 1][1], win[k + 2][1]
        if name is None or (bl & 0xFC000000) != 0x94000000:          # bl <str compare>
            continue
        if (cb & 0xFF00001F) not in (0x34000000, 0x35000000):       # cbz/cbnz w0
            continue
        store_va = (win[k + 3][0] if (cb >> 24) & 1
                    else win[k + 2][0] + (_sext((cb >> 5) & 0x7FFFF, 19) << 2))
        if store_va not in idx:
            continue
        st = win[idx[store_va]][1]
        if (st & 0xFFC00000) != 0xB9000000:                         # str wS, [xB, #imm]
            continue
        fields[name] = (st & 0x1F, (st >> 5) & 0x1F, ((st >> 10) & 0xFFF) * 4, store_va)
    if b"exceptor:off" not in fields:
        raise ValueError("option parsing code not recognised")
    last_store = max(f[3] for f in fields.values())
    flavor = "16.x-bool" if fields[b"exceptor:off"][0] == 31 else "17.x-mode"
    sites = {}
    for name, (_src, base, off, _sva) in fields.items():
        if name == b"exceptor:handler-only":
            continue
        hits = []
        for va, w in win:
            if va <= last_store or (w & 0xFFC00000) != 0xB9400000:  # ldr wN, [xB, #imm]
                continue
            if ((w >> 5) & 0x1F) != base or ((w >> 10) & 0xFFF) * 4 != off:
                continue
            if idx[va] + 1 >= len(win):
                continue
            nxt, rd = win[idx[va] + 1][1], w & 0x1F
            if (nxt & 0x7C00001F) in (0x34000000 | rd, 0x36000000 | rd):   # cb(n)z/tb(n)z wN
                hits.append((_seg_va2off(segs, va), va, rd, w))
        if len(hits) != 1:
            raise ValueError("%s: %d consumer sites (need exactly 1)"
                             % (name.decode(), len(hits)))
        sites[name] = hits[0]
    return flavor, sites


def ios_quiet_agent_patch(buf, sl, exceptor="off", keep=()):
    """Apply in place. exceptor: off | handler-only (17.x only). keep: option
    anchors to leave alone. Returns ([(file_off, old, new, option, value)],
    flavor), option being the anchor's name without ':off' (e.g. 'exceptor')."""
    flavor, sites = ios_agent_option_sites(buf, sl)
    done = []
    for name, (off, _va, rd, old) in sorted(sites.items()):
        if name == b"exceptor:off":
            if exceptor == "handler-only" and flavor == "16.x-bool":
                continue
            val = 0 if flavor == "16.x-bool" else {"off": 2, "handler-only": 1}[exceptor]
        elif name in keep:
            continue
        else:
            val = 0
        new = 0x52800000 | (val << 5) | rd                          # movz wRd, #val
        struct.pack_into("<I", buf, off, new)
        done.append((off, old, new, name.decode().split(":")[0], val))
    return done, flavor


# libsoup's WebSocket error pages (verbatim, NUL-terminated). strlen() is a
# compile-time constant, so the replacement keeps the length and %-conversions.
SOUP_ERROR_BODIES = [
    (b"<html><head><title>400 Forbidden</title></head>\r\n<body>Received invalid "
     b"WebSocket request</body></html>\r\n\0",
     b"<html><head><title>403 Forbidden</title></head><body>Forbidden</body></html>"),
    (b"<html><head><title>400 Bad Request</title></head>\r\n<body>Received invalid "
     b"WebSocket request: %s</body></html>\r\n\0",
     b"<html><head><title>400 Bad Request</title></head><body>%s</body></html>"),
]


def soup_body_patch(f) -> int:
    """Rewrite libsoup's distinctive WebSocket error bodies (server, gadget)."""
    n = 0
    for old, new in SOUP_ERROR_BODIES:
        body = old[:-1]
        repl = new.ljust(len(body) - 2, b" ") + b"\r\n"
        assert len(repl) == len(body) and repl.count(b"%") == body.count(b"%")
        for off in f.unprotected_hits(old):
            f.buf[off:off + len(body)] = repl
            n += 1
    return n


# Gum 17.x resident add-image notifier: an RW page tagged with this magic stays
# in the target after detach. One function both writes and matches it, from a
# single movz/movk x4 materialisation per slice.
GUM_RESIDENT_MAGIC = (0x6679, 0x6f74, 0x644e, 0x4d6f)           # 0x4d6f644e6f746679


def ios_resident_magic_patch(buf, sl, halves) -> int:
    """Rewrite every movz/movk materialisation of the magic in __text to the
    four 16-bit `halves` (all sites get the same value). Returns the count."""
    n = 0
    for lo, hi in sl.text_ranges():
        ws = struct.unpack_from("<%dI" % ((hi - lo) // 4), buf, lo)
        for i in range(len(ws) - 3):
            w = ws[i]
            if (w & 0xFFE00000) != 0xD2800000 or ((w >> 5) & 0xFFFF) != GUM_RESIDENT_MAGIC[0]:
                continue
            if not all((ws[i + k] & 0xFFE0001F) == (0xF2800000 | (k << 21) | (w & 0x1F))
                       and ((ws[i + k] >> 5) & 0xFFFF) == GUM_RESIDENT_MAGIC[k]
                       for k in (1, 2, 3)):
                continue
            for k in range(4):
                off = lo + 4 * (i + k)
                old = struct.unpack_from("<I", buf, off)[0]
                struct.pack_into("<I", buf, off, (old & ~(0xFFFF << 5)) | (halves[k] << 5))
            n += 1
    return n


def ios_replacement(token: bytes, rng: random.Random, cores: dict) -> bytes:
    """make_replacement(), but IOS_SPANS tokens only rename their core and every
    token sharing a core key gets the same core."""
    span = IOS_SPANS.get(token)
    if not span:
        return make_replacement(token, rng)
    key, a, b = span
    if key not in cores:
        cores[key] = make_replacement(token[a:b], rng)
    return token[:a] + cores[key] + token[b:]


class IosFile:
    """One Mach-O being patched: its role, bytes, slices and protected map."""

    def __init__(self, label: str, role: str, data: bytes):
        self.label, self.role = label, role
        self.orig = data
        self.buf = bytearray(data)
        self.slices = macho_slices(data)
        self.prot = _merge(macho_protected_ranges(data, self.slices)
                           + never_touch_ranges(data))
        self.starts = [s for s, _ in self.prot]

    def unprotected_hits(self, token: bytes):
        return [h for h in find_all(self.buf, token)
                if not overlaps_protected(self.prot, self.starts, h, len(token))]

    def all_hits(self, token: bytes):
        return find_all(self.buf, token)


def guess_ios_role(data: bytes, slices) -> str:
    sl = slices[0]
    if sl.filetype == MH_EXECUTE:
        return "server"
    if sl.exports and export_trie_has(data, sl.exports, b"_frida_agent_main"):
        return "agent"
    if b"FridaGadget" in data or b"frida-gadget" in data:
        return "gadget"
    return "dylib"


def print_ios_detections():
    print_catalog("Anti-Frida checks an iOS app can implement, and what mitigates each",
                  IOS_DETECTIONS,
                  [("binary", "handled by rewriting the Mach-O bytes."),
                   ("package", "handled by the renamed files/ids in the .deb."),
                   ("runtime", "need a Frida-side hook; patching cannot help.")])


def fetch_ios(version: str, which: str) -> str:
    asset = IOS_ARCHES[which]
    if asset == "gadget":
        url = FRIDA_IOS_GADGET_URL.format(ver=version)
    else:
        url = FRIDA_IOS_DEB_URL.format(ver=version, debarch=asset)
    try:
        return download_asset(url)
    except RuntimeError as exc:
        if "404" in str(exc) and which == "ios-roothide":
            raise RuntimeError("%s (roothide debs are only published for "
                               "frida 17.x+)" % exc)
        raise


def usbmux_forward(spec: str) -> int:
    """Forward 127.0.0.1:LPORT to device:RPORT over usbmuxd (what iproxy does),
    with no extra tools. Needs no lockdown pairing: usbmux Connect is enough."""
    try:
        lport, rport = ((int(x) for x in spec.split(":", 1)) if ":" in spec
                        else (int(spec), int(spec)))
    except ValueError:
        print("[!] --forward takes LPORT or LPORT:RPORT", file=sys.stderr)
        return 2
    if not (0 < lport < 65536 and 0 < rport < 65536):
        print("[!] --forward ports must be 1-65535", file=sys.stderr)
        return 2
    sock_path = os.environ.get("USBMUXD_SOCKET_ADDRESS", "/var/run/usbmuxd")

    def recv_exact(s, n):
        out = b""
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                raise ConnectionError("usbmuxd closed the connection")
            out += chunk
        return out

    def mux(msg):
        """One usbmuxd request -> (socket, reply dict). Raises on any I/O or
        protocol error (the socket is closed then)."""
        s = socket.socket(socket.AF_UNIX)
        try:
            s.connect(sock_path)
            body = plistlib.dumps(dict(msg, ClientVersionString="fridapatch",
                                       ProgName="fridapatch", kLibUSBMuxVersion=3))
            s.sendall(struct.pack("<IIII", 16 + len(body), 1, 8, 1) + body)
            need = struct.unpack("<I", recv_exact(s, 16)[:4])[0] - 16
            if not 0 <= need <= 1 << 20:
                raise ConnectionError("bad usbmuxd reply length %d" % need)
            return s, plistlib.loads(recv_exact(s, need))
        except BaseException:
            s.close()
            raise

    try:
        s, rep = mux({"MessageType": "ListDevices"})
        s.close()
    except Exception as exc:          # OSError, or a malformed plist reply
        print("[!] cannot talk to usbmuxd at %s: %s" % (sock_path, exc), file=sys.stderr)
        return 1
    devs = [d for d in rep.get("DeviceList", [])
            if d.get("Properties", {}).get("ConnectionType") == "USB"]
    if not devs:
        print("[!] no USB iOS device attached", file=sys.stderr)
        return 1
    dev = devs[0]
    udid = dev["Properties"].get("SerialNumber", "?")

    def pump(a, b):
        try:
            while True:
                r, _, _ = select.select([a, b], [], [])
                for x in r:
                    chunk = x.recv(65536)
                    if not chunk:
                        return
                    (b if x is a else a).sendall(chunk)
        except OSError:
            pass
        finally:
            a.close()
            b.close()

    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        ls.bind(("127.0.0.1", lport))
    except OSError as exc:
        print("[!] cannot listen on 127.0.0.1:%d: %s" % (lport, exc), file=sys.stderr)
        return 1
    ls.listen(16)
    print("[*] forwarding 127.0.0.1:%d -> %s:%d over usbmuxd (Ctrl-C to stop)"
          % (lport, udid, rport))
    try:
        while True:
            c, _ = ls.accept()
            try:
                d, rep = mux({"MessageType": "Connect", "DeviceID": dev["DeviceID"],
                              "PortNumber": socket.htons(rport)})
            except Exception as exc:  # usbmuxd gone or a malformed reply
                print("[!] usbmuxd connect failed: %s" % exc, file=sys.stderr)
                c.close()
                continue
            if rep.get("Number", 1) != 0:
                print("[!] device refused port %d (nothing listening?)" % rport,
                      file=sys.stderr)
                c.close()
                d.close()
                continue
            threading.Thread(target=pump, args=(c, d), daemon=True).start()
    except KeyboardInterrupt:
        print()
        return 0


def main_ios(args, ap, path: str, kind: str) -> int:
    """Patch an iOS .deb, or a single Mach-O (server / agent / gadget). `kind` is
    sniff_path()'s verdict: 'deb' or 'macho' (possibly .gz/.xz)."""
    if args.push:
        ap.error("--push is Android-only (adb); for iOS the SSH install commands "
                 "are printed at the end")
    if args.package is not None:
        ap.error("--package is Android-only (it names the app in the adb commands)")
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        if kind == "deb":
            deb = Deb(raw)
            servers = deb.find(lambda n: n.endswith("/usr/sbin/frida-server"))
            agents = deb.find(lambda n: os.path.basename(n) == "frida-agent.dylib")
            if len(servers) != 1:
                raise ValueError("expected one usr/sbin/frida-server in the .deb, "
                                 "found %d - is this a stock frida .deb?" % len(servers))
            entries = [("server", servers[0])] + [("agent", a) for a in agents[:1]]
            files = [IosFile(e[0].name.lstrip("./") or e[0].name, role, e[1])
                     for role, e in entries]
        else:
            deb, entries = None, []
            data = _gunzip_or_unxz(raw)
            if data is not raw:
                print("[*] input is compressed, decompressing in memory")
            sl = macho_slices(data)
            files = [IosFile(os.path.basename(path), guess_ios_role(data, sl), data)]
    except Exception as exc:
        print("[!] %s" % exc, file=sys.stderr)
        return 1

    print("[*] %s  (iOS %s)" % (path, "frida-server .deb" if deb else files[0].role))
    if deb:
        print("    package : %s %s (%s)" % (deb.control_field("Package"),
                                           deb.control_field("Version"),
                                           deb.control_field("Architecture")))
    for f in files:
        print("    %-7s %-44s %s" % (f.role, f.label,
                                     "+".join(s.arch for s in f.slices)))
        print("            size %d  sha256 %s" % (len(f.orig), sha256(f.orig)))

    roles = {f.role for f in files}
    if not deb and args.listen_unix:
        ap.error("--listen-unix rewrites the LaunchDaemon plist - give it the .deb "
                 "(for a Gadget, set \"address\": \"unix:/path\" in its .config)")
    if not deb and "gadget" not in roles and (args.token or args.ws_origin):
        ap.error("--token / --ws-origin go into the .deb's LaunchDaemon plist (or a "
                 "Gadget .config) - give it one of those")
    if (deb and args.listen_unix
            and deb.control_field("Architecture") == IOS_ARCHES["ios-roothide"]):
        ap.error("--listen-unix is not supported for roothide packages yet (the "
                 "plist's /bin/sh and socket paths are jbroot-relative there)")
    if args.patch_exports and not {"server", "agent"} <= roles:
        ap.error("--patch-exports needs the server AND the agent together - give it "
                 "the .deb")
    if args.quiet_agent and "agent" not in roles:
        ap.error("--quiet-agent patches the frida-agent - give it the .deb (Frida "
                 "Gadget has no option switches)")

    # ---- seed / port / tiers (shared with the ELF path) ----------------------
    seed_val, rng, port = derive_seed_port(args)
    tiers, selected = select_patterns(
        args, IOS_PATTERNS, "--aggressive renames bare 'frida', including the D-Bus "
        "wire names: a stock host client cannot talk to the result.")

    nprot = sum(len(f.prot) for f in files)
    print("\n[*] protected %d header/code/pointer/__LINKEDIT/signature region(s) "
          "across %d Mach-O slice(s); string hits there are skipped (install "
          "names and codesign identifiers stay editable)."
          % (nprot, sum(len(f.slices) for f in files)))

    in_proc = [f for f in files if f.role in ("agent", "gadget")]
    found_tokens = {t for toks in IOS_DETECTION_TOKENS.values() for t in toks
                    if any(f.unprotected_hits(t) for f in in_proc)}

    # ---- --patch-exports: rename the agent entrypoint everywhere ------------
    entry_new = None
    if args.patch_exports:
        srv = [f for f in files if f.role == "server"]
        agt = [f for f in files if f.role == "agent"]
        entry_old = b"frida_agent_main"
        entry_new = make_replacement(entry_old, rng)
        n_srv = n_agt = 0
        for f in srv:
            hits = find_all(f.buf, b"\x00" + entry_old + b"\x00")
            bare = [sl.arch for sl in f.slices
                    if not any(sl.base <= h < sl.base + sl.size for h in hits)]
            if bare:
                print("[!] --patch-exports: no frida_agent_main string in the %s server "
                      "slice(s) - renaming only the agent would break every attach; "
                      "nothing written" % ",".join(bare), file=sys.stderr)
                return 1
            for h in hits:
                f.buf[h + 1:h + 1 + len(entry_old)] = entry_new
                n_srv += 1
        for f in agt:
            linkedit = [(o, o + s) for sl in f.slices for seg, o, s in sl.segments
                        if seg == "__LINKEDIT"]
            for h in find_all(f.buf, b"_" + entry_old + b"\x00"):
                if any(lo <= h < hi for lo, hi in linkedit):
                    f.buf[h + 1:h + 1 + len(entry_old)] = entry_new
                    n_agt += 1
            for sl in f.slices:
                if not (sl.exports and export_trie_has(f.buf, sl.exports, b"_" + entry_new)
                        and not export_trie_has(f.buf, sl.exports, b"_" + entry_old)):
                    print("[!] --patch-exports: the %s export trie does not resolve "
                          "the renamed entrypoint (shared trie edge?) - aborting, "
                          "nothing written" % sl.arch, file=sys.stderr)
                    return 1
        print("\n[*] agent entrypoint  frida_agent_main -> %s  (server %d, agent "
              "trie+symtab %d; trie walk verified)" % (entry_new.decode(), n_srv, n_agt))

    # ---- strings, one replacement per token across ALL files ---------------
    print("\n[*] string indicators")
    print("    %-20s %-20s %5s %5s  %s" % ("token", "replacement", "hits", "skip", "role"))
    repl_map, cores, patched_tokens = {}, {}, set()
    total = 0
    for token, _tier, functional, desc in selected:
        hits = {id(f): f.unprotected_hits(token) for f in files}
        nhit = sum(len(v) for v in hits.values())
        skipped = sum(len(f.all_hits(token)) for f in files) - nhit
        if not nhit:
            print("    %-20s %-20s %5d %5d  %s" % (disp(token), "-", 0, skipped, desc))
            continue
        if functional and skipped:
            # All-or-nothing: a functional token renamed in some places but not
            # in a protected one would desynchronise server<->agent<->package.
            print("    %-20s %-20s %5d %5d  %s" % (disp(token), "KEPT", nhit, skipped, desc))
            print("    %-20s   ^ functional token also occurs inside a protected "
                  "region - left intact everywhere to stay consistent" % "")
            continue
        repl = ios_replacement(token, rng, cores)
        for f in files:
            for off in hits[id(f)]:
                f.buf[off:off + len(token)] = repl
        repl_map[token] = repl
        patched_tokens.add(token)
        total += nhit
        print("    %-20s %-20s %5d %5d %s %s" % (disp(token), disp(repl), nhit, skipped,
                                                 "*" if functional else " ", desc))
    print("    (* = resolved at runtime; every occurrence gets the same replacement)")
    if total == 0:
        print("\n[!] zero indicators found - already patched, or not a frida build.")

    # ---- port ---------------------------------------------------------------
    # Compiled in only if EVERY listener slice was rewritten: a slice skipped for
    # --max-port-sites (or with no site) still binds 27042 on devices that run it.
    port_imm, slice_moved = 0, []
    listeners = [f for f in files if f.role in ("server", "gadget")]
    if args.patch_port and port not in FRIDA_PROBED_PORTS:
        print("\n[*] default-port rewrite  %d -> %d" % (DEFAULT_CONTROL_PORT, port))
        for f in listeners:
            for sl in f.slices:
                sites = port_imm_sites(sl.port_arch, DEFAULT_CONTROL_PORT, port,
                                       [(lo, bytes(f.buf[lo:hi])) for lo, hi in sl.text_ranges()])
                if len(sites) > args.max_port_sites and not args.force:
                    print("    [!] %s %s: %d sites (> --max-port-sites); skipped - "
                          "--force patches them anyway" % (f.role, sl.arch, len(sites)))
                    slice_moved.append(False)
                    continue
                for off, poff, wb, tag in sites:
                    f.buf[off + poff:off + poff + len(wb)] = wb
                    port_imm += 1
                    print("    %-7s %-7s %-9s 0x%08x" % (f.role, sl.arch, tag, off))
                slice_moved.append(bool(sites))
        if not port_imm:
            print("    no immediate found - the -l flag is what moves the port")
        elif not all(slice_moved):
            print("    [!] not every slice was rewritten - the port is NOT treated as "
                  "compiled in (the plist / .config must pass it)")
    port_compiled_in = port_imm > 0 and all(slice_moved)   # implies a non-probed port

    # ---- libsoup WebSocket error pages (what a bad /ws upgrade gets back) -----
    nsoup = sum(soup_body_patch(f) for f in listeners)
    if nsoup:
        print("\n[*] HTTP error pages  libsoup 'Received invalid WebSocket request' "
              "bodies rewritten (%d)" % nsoup)

    # ---- 17.x resident-notifier magic (stays in the target after detach) ------
    if "signature" in tiers:
        mrng = _sub_rng(seed_val, b"magic")
        halves = tuple(mrng.randrange(1, 0x10000) for _ in range(4))
        nmagic = {}
        for f in files:
            if f.role == "agent":
                for sl in f.slices:
                    nmagic[sl.arch] = ios_resident_magic_patch(f.buf, sl, halves)
        if any(nmagic.values()):
            print("\n[*] resident-notifier magic 0x%04x%04x%04x%04x -> 0x%04x%04x%04x%04x  (%s)"
                  % (tuple(reversed(GUM_RESIDENT_MAGIC)) + tuple(reversed(halves))
                     + (", ".join("%s x%d" % kv for kv in nmagic.items()),)))

    # ---- --quiet-agent: agent start-option defaults ---------------------------
    # quiet: None (flag not given) or {option: value written}, e.g. {"exceptor": 2}
    quiet, quiet_flavors = None, set()
    if args.quiet_agent:                    # the agent is there: checked up front
        keepq = set()
        if not args.quiet_tsm:
            keepq.add(b"thread-suspend-monitor:off")
        if not args.quiet_unwind:
            keepq.add(b"unwind-broker:off")
        print("\n[*] agent start-option defaults (--quiet-agent %s)" % args.quiet_agent)
        quiet = {}
        for agent in (f for f in files if f.role == "agent"):
            for sl in agent.slices:
                try:
                    done, flavor = ios_quiet_agent_patch(agent.buf, sl, args.quiet_agent, keepq)
                except ValueError as exc:
                    print("[!] --quiet-agent: %s slice: %s - nothing written "
                          "(drop the flag for this build)" % (sl.arch, exc), file=sys.stderr)
                    return 1
                quiet_flavors.add(flavor)
                if flavor == "16.x-bool" and args.quiet_agent == "handler-only":
                    print("    [!] %s: 16.x has no handler-only mode - exceptor left ON "
                          "(use --quiet-agent off)" % sl.arch)
                for off, old, new, option, val in done:
                    print("    agent   %-7s 0x%08x  %08x -> %08x  %s -> %d (%s)"
                          % (sl.arch, off, old, new, option, val, flavor))
                    quiet[option] = val

    # ---- re-sign ---------------------------------------------------------------
    print("\n[*] code signature (ad-hoc CodeDirectory page hashes, in place)")
    for f in files:
        if bytes(f.buf) == f.orig:
            print("    %-7s unchanged" % f.role)
            continue
        adhoc = [sl.arch for sl in f.slices if codesig_make_adhoc(f.buf, sl)]
        try:
            n = sum(codesig_rehash(f.buf, sl) for sl in f.slices)
        except ValueError as exc:
            print("[!] %s: %s" % (f.role, exc), file=sys.stderr)
            return 1
        if adhoc:
            print("    %-7s developer (CMS) signature dropped -> ad-hoc (%s): patched code "
                  "cannot keep it; trustcache the CDHash or re-sign" % (f.role, ",".join(adhoc)))
        print("    %-7s %d page/special-slot hash(es) rewritten across %d slice(s)"
              % (f.role, n, len(f.slices)))

    # ---- verify --------------------------------------------------------------
    print("\n[*] verification")
    ok = True
    for f in files:
        out = bytes(f.buf)
        if len(out) != len(f.orig):
            print("    [!] %s SIZE CHANGED" % f.role)
            ok = False
        try:
            again = macho_slices(out)
        except ValueError as exc:
            print("    [!] %s no longer parses: %s" % (f.role, exc))
            ok = False
            continue
        sig = [(sl.arch, codesig_check(out, sl)) for sl in again]
        bad = [(a, c) for a, cds in sig for c in cds if c[1]]
        if out != f.orig:
            bad += [(sl.arch, ("stale CMS signature", 1, 1)) for sl in again
                    if codesig_cms_len(out, sl)]
        unsigned = [a for a, cds in sig if not cds]
        print("    %-7s size unchanged, Mach-O parses, signature %s%s"
              % (f.role, "OK (%s)" % ", ".join("%s:%s" % (a, "+".join(c[0] for c in cds))
                                              for a, cds in sig if cds)
                 if not bad else "BAD %r" % bad,
                 ("  [unsigned slices: %s]" % ",".join(unsigned)) if unsigned else ""))
        ok = ok and not bad
        left = {t: len(f.unprotected_hits(t)) for t, _tier, _fn, _d in selected
                if t in patched_tokens}
        residual = ["%s x%d" % (disp(t), n) for t, n in left.items() if n]
        if residual:
            print("    [!] %s residual patched tokens: %s" % (f.role, ", ".join(residual)))
            ok = False
    for f in listeners:
        left = sum(len(f.unprotected_hits(old)) for old, _n in SOUP_ERROR_BODIES)
        if left:
            print("    [!] %s still carries %d libsoup error page(s)" % (f.role, left))
            ok = False
    for f in in_proc:
        out = bytes(f.buf)
        for probe in RESIDUAL_PROBES:
            n = len(find_all(out, probe))
            if n:
                print("    %-7s residual %-6s x%d" % (f.role, probe.decode(), n))
        n = len(find_all(out, b"frida_agent_main"))
        if n:
            print("    %-7s residual frida_agent_main x%d (export; --patch-exports "
                  "renames it)" % (f.role, n))

    # ---- coverage --------------------------------------------------------------
    print_ios_coverage(files, deb, args, port, port_compiled_in, quiet, quiet_flavors,
                       found_tokens, patched_tokens, entry_new)

    rc = finish_check(args, ok)
    if rc is not None:
        return rc

    # ---- write ------------------------------------------------------------------
    if not deb:
        f = files[0]
        stem = os.path.basename(path)
        for suf in (".gz", ".xz"):
            if stem.endswith(suf):
                stem = stem[:-len(suf)]
        if f.role == "gadget":
            default = args.name + ".dylib"       # the FILE name is what dyld lists
        else:
            default = os.path.splitext(stem)[0] + "-patched" + os.path.splitext(stem)[1]
        outpath = args.output or os.path.join(os.path.dirname(path), default)
        if not write_output(outpath, bytes(f.buf)):
            return 1
        print("\n[+] wrote %s (%s, mode 755)" % (outpath, f.role))
        _print_ios_single(f, outpath, port, port_compiled_in, args)
        return 0

    try:
        plan = _rewrite_deb(deb, files, entries, repl_map, cores, args, port,
                            port_compiled_in, rng)
    except ValueError as exc:
        print("\n[!] %s - not writing output." % exc, file=sys.stderr)
        return 1
    outpath = args.output or ((path[:-4] if path.endswith(".deb") else path)
                              + "-patched.deb")
    if not write_output(outpath, deb.pack()):
        return 1
    print("\n[+] wrote %s" % outpath)
    _print_ios_deb(plan, outpath, port, port_compiled_in)
    return 0


def print_ios_coverage(files, deb, args, port, port_compiled_in, quiet, quiet_flavors,
                       found_tokens, patched_tokens, entry_new):
    """The per-detection coverage report for an iOS run."""
    roles = {f.role for f in files}
    in_proc = [f for f in files if f.role in ("agent", "gadget")]
    token_tier = {p[0]: p[1] for p in IOS_PATTERNS}
    # exceptor OFF is 2 in a 17.x GumExceptorMode field, 0 in a 16.x enable flag
    exceptor_off = quiet is not None and quiet.get("exceptor") == (
        2 if "17.x-mode" in quiet_flavors else 0)
    print("\n[*] detection coverage")
    for d in IOS_DETECTIONS:
        did = d["id"]
        if d["fix"] == "runtime":
            state = "NOT COVERED  needs a Frida-side hook"
        elif did == "port-sweep-fingerprint":
            if "server" not in roles and "gadget" not in roles:
                state = "n/a (no listener in this input)"
            elif deb and args.listen_unix:
                state = "covered (unix socket, no TCP listener)"
            elif args.ws_origin and deb:
                state = "partial - answers 403 (not 101); still an HTTP listener (--listen-unix removes it)"
            elif "gadget" in roles and args.ws_origin:
                state = "partial - with the printed .config \"origin\" it answers 403 (not 101)"
            elif "gadget" in roles:
                state = ("NOT COVERED by the binary - gadget config: \"origin\" (403) or "
                         "an \"address\": \"unix:...\" listener")
            else:
                state = "NOT COVERED  add --listen-unix (or --ws-origin)"
        elif did in ("inline-hook-check", "exception-port-check", "signal-handler-check"):
            if "agent" not in roles:
                state = ("n/a for Gadget (no option switches; its exceptor and monitors "
                         "stay)" if "gadget" in roles else "n/a (the agent is what hooks)")
            elif quiet is None:
                state = "NOT COVERED  add --quiet-agent"
            elif did == "inline-hook-check":
                left = []
                if not exceptor_off:
                    left.append("signal/sigaction")
                if quiet.get("exit-monitor") != 0:
                    left.append("exit/_exit/abort")
                if quiet.get("thread-suspend-monitor") != 0:
                    left.append("task_threads/thread_suspend/thread_resume (--quiet-tsm)")
                if quiet.get("unwind-broker") != 0 and any(
                        b"\0unwind-broker:off\0" in f.buf for f in files if f.role == "agent"):
                    left.append("_dyld_find_unwind_sections on 17.x (--quiet-unwind)")
                tail = ("dyld decDlRefCount (17.x) and your own hooks remain"
                        if "17.x-mode" in quiet_flavors else "your own hooks remain")
                state = ("partial - still hooked: %s; %s" % (", ".join(left), tail)
                         if left else "covered (%s)" % tail)
            else:
                state = ("covered (exceptor off)" if exceptor_off
                         else "NOT COVERED  exceptor handler-only keeps ports/handlers")
        elif did == "default-port-probe" and deb and args.listen_unix:
            state = "covered (unix socket, no TCP listener)"
        elif did == "default-port-probe":
            if "server" not in roles and "gadget" not in roles:
                state = "n/a (no listener in this input)"
            elif port in FRIDA_PROBED_PORTS:
                state = "NOT COVERED  port %d is one detectors probe (pick another -p)" % port
            elif port_compiled_in:
                state = "covered (port %d compiled in)" % port
            elif deb:
                state = "covered via -l 127.0.0.1:%d in the LaunchDaemon plist" % port
            else:
                state = ("covered only if you pass -l 127.0.0.1:%d / set the gadget "
                         "config port (or use --patch-port)" % port)
        elif d["fix"] == "package":
            state = ("covered (renamed in the .deb)" if deb
                     else "n/a - rename the files yourself (patch the .deb instead)")
        elif did == "dyld-image-scan" and "gadget" not in roles:
            state = "covered (frida-server's agent is never registered with dyld)"
        else:
            if not in_proc:
                state = "n/a (the in-app part is the agent/gadget - patch the .deb)"
            else:
                state = token_coverage(IOS_DETECTION_TOKENS.get(did, []), found_tokens,
                                       patched_tokens, token_tier)
                if did == "memory-signature-scan" and entry_new is None and "agent" in roles:
                    state += "; frida_agent_main needs --patch-exports"
        print("    %-24s %s" % (did, state))


def _rewrite_deb(deb, files, entries, repl_map, cores, args, port, port_compiled_in,
                 rng):
    """Put the patched Mach-Os back and rename every artifact so that it agrees
    with what the patched binary will look for. Returns a summary dict."""
    for (_role, entry), f in zip(entries, files):
        entry[1] = bytes(f.buf)

    label_old = b"re.frida.server"
    label = (repl_map.get(label_old) or make_replacement(label_old, rng)).decode()
    server_entry = entries[0][1]
    prefix = server_entry[0].name[:-len("/usr/sbin/frida-server")]   # "./var/jb" or "."
    agent_file = (repl_map[b"frida-agent"].decode() + ".dylib"
                  if b"frida-agent" in repl_map else None)
    agent_dir = cores.get("agentdir", b"").decode() or None

    def new_name(name: str) -> str:
        parts = name.split("/")
        for i, comp in enumerate(parts):
            parent = parts[i - 1] if i else ""
            if comp == "frida-server" and parent == "sbin":
                parts[i] = args.name
            elif agent_dir and parent == "lib" and comp in ("frida", "frida-1.0"):
                parts[i] = agent_dir + comp[len("frida"):]
            elif agent_file and comp == "frida-agent.dylib":
                parts[i] = agent_file
            elif comp == "re.frida.server.plist":
                parts[i] = label + ".plist"
        return "/".join(parts)

    renames = {}
    for ti, _body in deb.data:
        nn = new_name(ti.name)
        if nn != ti.name:
            renames[ti.name] = nn
            ti.name = nn

    dev_prefix = prefix[1:] if prefix.startswith(".") else prefix   # "/var/jb" or ""
    server_dev = "%s/usr/sbin/%s" % (dev_prefix, args.name)

    def fix_text(body: bytes) -> bytes:
        body = body.replace(b"/usr/sbin/frida-server", ("/usr/sbin/" + args.name).encode())
        return body.replace(label_old, label.encode())

    def low(n):
        return "".join(rng.choice(string.ascii_lowercase) for _ in range(n))

    plist_dev = unix_sock = None
    for entry in deb.data:
        ti, body = entry
        if body is None or not ti.name.endswith(".plist") or "/LaunchDaemons/" not in ti.name:
            continue
        pl = plistlib.loads(body)
        pl["Label"] = label
        if isinstance(pl.get("Program"), str):
            pl["Program"] = fix_text(pl["Program"].encode()).decode()
        argv = [fix_text(a.encode()).decode() for a in pl.get("ProgramArguments", [])]
        extra = []
        if args.token:
            extra += ["--token", args.token]
        if args.ws_origin:
            extra += ["--origin", args.ws_origin]
        if args.listen_unix:
            sock_dir = "%s/var/%s" % (dev_prefix, low(10))
            unix_sock = "%s/%s" % (sock_dir, low(8))
            sh = dev_prefix + "/bin/sh"
            q = shlex.quote
            server_cmd = " ".join(q(a) for a in [argv[0], "-l", "unix:" + unix_sock] + extra)
            # launchd's default PATH (/usr/bin:/bin:/usr/sbin:/sbin) has no mkdir/chmod/rm
            # on a rootless jailbreak - they live under /var/jb only (device-verified)
            path = (("PATH=" + ":".join("%s%s" % (dev_prefix, d) for d in ("/usr/bin", "/bin"))
                     + ":/usr/bin:/bin:/usr/sbin:/sbin; export PATH; ") if dev_prefix else "")
            # root-owned 0700 dir: apps (uid 501) get EACCES; reach it with ssh -L as root
            # (Procursus sshd refuses streamlocal forwarding for non-root users)
            cmd = (path + "umask 077; mkdir -p {d} && chmod 700 {d}; rm -f {s}; exec {srv}"
                   ).format(d=q(sock_dir), s=q(unix_sock), srv=server_cmd)
            pl["Program"] = sh
            argv = [sh, "-c", cmd]
        else:
            if not port_compiled_in:
                argv += ["-l", "127.0.0.1:%d" % port]
            argv += extra
        pl["ProgramArguments"] = argv
        entry[1] = plistlib.dumps(pl, fmt=plistlib.FMT_XML)
        if args.listen_unix or args.token:
            ti.mode = 0o600           # args / token not readable by uid 501 (apps)
        plist_dev = dev_prefix + ti.name[len(prefix):]

    for entry in deb.control:
        ti, body = entry
        if body is None:
            continue
        base = os.path.basename(ti.name)
        if base == "control":
            fields, order = {}, []
            for line in body.decode("utf-8", "replace").splitlines():
                if ":" in line and not line.startswith((" ", "\t")):
                    k, v = line.split(":", 1)
                    fields[k.strip()] = v.strip()
                    order.append(k.strip())
            fields["Package"] = label
            fields["Name"] = args.name
            fields["Description"] = "system service"
            fields["Maintainer"] = "local"
            fields["Conflicts"] = ", ".join(STOCK_IOS_PACKAGES)
            for k in ("Homepage", "Author", "Size", "Depiction", "Icon"):
                fields.pop(k, None)
            for k in ("Name", "Description", "Maintainer", "Conflicts"):
                if k not in order:
                    order.append(k)
            entry[1] = ("".join("%s: %s\n" % (k, fields[k]) for k in order
                                if k in fields)).encode()
        else:
            entry[1] = fix_text(body)

    # The agent path the PATCHED server will build must exist in the package.
    srv = bytes(files[0].buf)
    for ti, body in deb.data:
        if body is None or not ti.name.endswith(".dylib") or "/usr/lib/" not in ti.name:
            continue
        d_name, f_name = ti.name.split("/")[-2], ti.name.split("/")[-1]
        has_file = f_name.encode() in srv
        has_dir = (("/%s/" % d_name).encode() in srv
                   or ("\x00%s\x00" % d_name).encode() in srv)
        if not (has_file and has_dir):
            raise ValueError("package agent %s does not match the agent path in the "
                             "patched server (file %s, dir %s)"
                             % (ti.name, "ok" if has_file else "MISSING",
                                "ok" if has_dir else "MISSING"))

    return dict(label=label, server=server_dev, plist=plist_dev, unix=unix_sock,
                token=args.token, origin=args.ws_origin,
                agent=[dev_prefix + n[len(prefix):] for n in renames.values()
                       if n.endswith(".dylib")],
                renames=renames, prefix=dev_prefix,
                arch=deb.control_field("Architecture"))


def _print_ios_deb(plan, outpath, port, compiled_in):
    deb_name = os.path.basename(outpath)
    roothide = plan["arch"] == "iphoneos-arm64e"
    print("""
==============================================================
  PORT   : %s
  SERVER : %s
  AGENT  : %s
  LABEL  : %s   (dpkg package id + launchd job)%s
==============================================================

  # 0. reach SSH over USB (pick one; leave it running)
  ./fridapatch.py --forward 2222:22          # built in, no extra tools
  iproxy 2222 22                             # libimobiledevice

  # 1. copy, remove the stock package (it still answers on 27042), install
  scp -P 2222 %s mobile@127.0.0.1:/var/mobile/Documents/
  ssh -p 2222 mobile@127.0.0.1
    sudo dpkg -r %s
    # replacing an earlier fridapatch build? it has another label (seed/flags/version
    # change it) but the same server path: dpkg -l | grep <version>, dpkg -r it first
    sudo dpkg -i /var/mobile/Documents/%s
    launchctl list | grep %s || sudo launchctl load %s
    # (Procursus dpkg runs extrainst_, which loads the job; plain dpkg does not)

%s""" % (("none  (unix socket %s)" % plan["unix"]) if plan.get("unix") else
       "%d  (%s)" % (port, "compiled in" if compiled_in else "-l in the LaunchDaemon plist"),
       plan["server"], ", ".join(plan["agent"]) or "(unchanged)", plan["label"],
       "\n  (roothide: paths are relative to the jbroot)" if roothide else "",
       deb_name, " ".join(STOCK_IOS_PACKAGES), deb_name, plan["label"],
       plan["plist"], _ios_drive_block(plan, port)))


def _auth_args(token, origin) -> str:
    """' --token T --origin O' (shell-quoted) for the printed frida commands."""
    return "".join(" %s %s" % (flag, shlex.quote(v))
                   for flag, v in (("--token", token), ("--origin", origin)) if v)


def _ios_drive_block(plan, port):
    """Host-side 'how to connect' lines for the chosen listener."""
    auth = _auth_args(plan.get("token"), plan.get("origin"))
    if plan.get("unix"):
        home = (plan.get("prefix") or "") + "/var/root"
        lines = ["  # 2. no TCP port on the device: tunnel the unix socket over SSH AS ROOT",
                 "  #    (%s; sshd refuses unix-socket forwarding for mobile)" % plan["unix"],
                 "  #    one-time: put your public key in %s/.ssh/authorized_keys (0700/0600)"
                 % home,
                 "  ssh -N -o ExitOnForwardFailure=yes -p 2222 \\",
                 "      -L 127.0.0.1:27042:%s root@127.0.0.1 &" % plan["unix"]]
        hp = "127.0.0.1:27042"
    else:
        lines = ["  # 2. forward the moved port and drive it",
                 "  ./fridapatch.py --forward %d               # or: iproxy %d %d"
                 % (port, port, port)]
        hp = "127.0.0.1:%d" % port
    cmds = [("frida-ps -H %s%s" % (hp, auth), "all processes"),
            ("frida-ps -H %s%s -a" % (hp, auth), "running apps"),
            ("frida-ps -H %s%s -ai" % (hp, auth), "installed apps (bundle ids for -f)"),
            ("frida -H %s%s -n <AppName>" % (hp, auth), "attach to a running app"),
            ("frida -H %s%s -f <bundle.id> -l bypass.js" % (hp, auth), None)]
    width = max([46] + [len(c) + 2 for c, note in cmds if note])   # 46 = the --forward comment column
    lines += ["  " + (c.ljust(width) + "# " + note if note else c) for c, note in cmds]
    if plan.get("token") or plan.get("origin"):
        lines.append("  # python: frida.get_device_manager().add_remote_device(%r%s%s)"
                     % (hp, ", token=%r" % plan["token"] if plan.get("token") else "",
                        ", origin=%r" % plan["origin"] if plan.get("origin") else ""))
    return "\n".join(lines) + "\n"


def _print_ios_single(f, outpath, port, compiled_in, args):
    if f.role == "gadget":
        base = os.path.splitext(os.path.basename(outpath))[0]
        inter = {"type": "listen", "address": "127.0.0.1", "port": port, "on_load": "resume"}
        if args.token:
            inter["token"] = args.token
        if args.ws_origin:
            inter["origin"] = args.ws_origin
        auth = _auth_args(args.token, args.ws_origin)
        gadget_cfg = json.dumps({"interaction": inter})
        print("""
==============================================================
  GADGET : %s   PORT : %d%s
==============================================================
  # Inject it under a neutral name - the FILE name is what dyld lists:
  #   Payload/<App>.app/Frameworks/%s.dylib
  # Gadget reads its config from the same basename next to it:
  #   Payload/<App>.app/Frameworks/%s.config
  %s
  # then: forward the port over USB and connect with -H
  ./fridapatch.py --forward %d
  frida -H 127.0.0.1:%d%s -n Gadget

  # Jailbroken alternative (no re-signing): tweak-inject it. Copy %s.dylib,
  # %s.config and a filter %s.plist into /var/jb/usr/lib/TweakInject/
  #   { Filter = { Bundles = ( "<bundle.id>" ); }; }
  # Dopamine does not trust a dylib dlopen'ed from there by itself (dyld:
  # "code signature invalid") - add the patched CDHash(es) first:
%s
  # (re-signing the IPA with your own identity replaces the signature, so
  #  this step is only for the jailbreak/tweak-loader route)
""" % (outpath, port, " (compiled in)" if compiled_in else " (set it in the .config)",
       base, base, gadget_cfg, port, port, auth, base, base, base,
       "\n".join("  sudo jbctl trustcache add %s      # %s" % (h, a)
                  for a, h in cdhashes(f.buf, f.slices))))
    elif f.role == "server":
        print("\n  # Standalone server: ship it with the matching agent - patch the "
              ".deb instead,\n  # so the agent dir/file the server now looks for "
              "actually exist.\n  %s -l 127.0.0.1:%d" % (outpath, port))
    else:
        print("\n  # Patched %s. Patch the whole .deb so the server and agent agree."
              % f.role)


def _sub_rng(seed_val, tag: bytes):
    """An RNG stream of its own, derived from the seed, so one choice never shifts
    another's random draws (reproducible builds)."""
    return random.Random(hashlib.sha256(repr(seed_val).encode() + b"|" + tag).digest())


def derive_seed_port(args):
    """(seed_val, rng, port). rng drives the string replacements; the port has
    its own stream derived from the seed, so whether -p is given never shifts
    the replacements (reproducible builds). Warns on a port detectors probe."""
    seed_val = args.seed if args.seed is not None else os.urandom(16)
    rng = random.Random(seed_val)
    port_rng = _sub_rng(seed_val, b"port")
    if args.port is None:
        port = port_rng.randint(PORT_MIN, PORT_MAX)
        while port in FRIDA_PROBED_PORTS:
            port = port_rng.randint(PORT_MIN, PORT_MAX)
    else:
        port = args.port
    if port in FRIDA_PROBED_PORTS:
        print("[!] --port %d is a port detectors probe for Frida; the default-port"
              " probe will still fire and --patch-port is a no-op. Pick another "
              "port unless you meant to keep the default." % port)
    return seed_val, rng, port


def resolve_keep(names):
    """(token bytes to leave alone, names matching no token). A name may be the
    token itself, its printed form (gmain\\0), or that without the \\0 bounds
    (gmain) - the bounded tokens cannot be typed otherwise."""
    forms = {}
    for tok in {p[0] for p in PATTERNS + IOS_PATTERNS}:
        for form in (tok.decode("ascii", "replace"), disp(tok), disp(tok).replace("\\0", "")):
            forms.setdefault(form, set()).add(tok)
    keep = set()
    for n in names:
        keep |= forms.get(n, set())
    return keep, [n for n in names if n not in forms]


def select_patterns(args, patterns, aggressive_note):
    """(tiers, patterns to apply - longest first) for the chosen flags."""
    tiers = {"safe"}
    if args.patch_signatures:
        tiers.add("signature")
    if args.patch_rpc:
        tiers.add("rpc")
    if args.aggressive:
        tiers.update({"signature", "rpc", "aggressive"})
        print("\n[!] " + aggressive_note)
    keep = resolve_keep(args.keep)[0]
    selected = [p for p in patterns if p[1] in tiers and p[0] not in keep]
    selected.sort(key=lambda p: len(p[0]), reverse=True)
    return tiers, selected


def port_imm_sites(arch, old_val, new_val, regions):
    """Opcode-anchored instruction sites that materialise `old_val` (see
    port_encodings), planned against `regions` = [(abs_start, bytes)], a
    pre-write snapshot: [(abs_off, imm_off, new_bytes, tag)]."""
    sites = []
    for (opat, align, tag, poff, plen), (npat, *_r) in zip(port_encodings(arch, old_val),
                                                          port_encodings(arch, new_val)):
        for lo, seg in regions:
            for off in find_all(seg, opat):
                if (lo + off) % align == 0:
                    sites.append((lo + off, poff, npat[poff:poff + plen], tag))
    return sites


def write_output(path: str, data: bytes) -> bool:
    """Write atomically (temp file in the same directory, then rename), mode
    755: an interrupt or error never leaves a truncated file or clobbers an
    earlier good build. False (after a message) if it cannot be written."""
    tmp = os.path.join(os.path.dirname(os.path.abspath(path)),
                       ".%s.%d.tmp" % (os.path.basename(path) or "out", os.getpid()))
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o755)
        os.replace(tmp, path)
        return True
    except OSError as exc:
        print("[!] cannot write %s: %s" % (path, exc.strerror or exc), file=sys.stderr)
        return False
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        description="Patch a frida-server (Android ELF, or iOS .deb / Mach-O / "
                    "FridaGadget) to survive in-app anti-Frida checks.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    ap.add_argument("binary", nargs="?",
                    help="stock frida-server: Android ELF (.xz accepted), or iOS "
                         ".deb / Mach-O server, agent or FridaGadget (.gz/.xz "
                         "accepted) - the format is auto-detected")
    ap.add_argument("--fetch", metavar="VERSION",
                    help="download the stock frida-server (or iOS .deb / gadget) "
                         "for this version from GitHub releases, then patch it "
                         "(requires --arch)")
    ap.add_argument("--arch", choices=FRIDA_ANDROID_ARCHES + tuple(IOS_ARCHES),
                    help="target for --fetch. Android: %s. iOS: ios-rootless "
                         "(Dopamine/palera1n /var/jb), ios-rootful, ios-roothide "
                         "(17.x+), ios-gadget (FridaGadget.dylib)"
                         % ", ".join(FRIDA_ANDROID_ARCHES))
    ap.add_argument("-o", "--output",
                    help="output path (default, next to the input: <input>-patched; "
                         "iOS .deb <input>-patched.deb; iOS Gadget <name>.dylib; "
                         "other iOS Mach-O <stem>-patched<ext>)")
    ap.add_argument("-n", "--name", default="sysmon",
                    help="on-device name (default: sysmon). Android: the file to push "
                         "as; iOS .deb: usr/sbin/<name> and the package Name; iOS "
                         "Gadget: the output file name, which dyld lists")
    ap.add_argument("-p", "--port", type=int,
                    help="control port, %d-%d (default: random)" % (PORT_MIN, PORT_MAX))
    ap.add_argument("-s", "--seed", type=int,
                    help="RNG seed, for a reproducible build")
    ap.add_argument("--patch-port", action="store_true",
                    help="also rewrite the hardcoded default port in .text, so "
                         "the server listens correctly with no -l flag")
    ap.add_argument("--patch-signatures", action="store_true",
                    help="rewrite in-process memory-scan markers: "
                         "FridaScriptEngine, GumScript, GumInterceptor and the "
                         "frida-gum / frida/runtime/ sourcemap paths carried in the "
                         "agent (iOS also: FridaAnonymous, the 17.x resident magic)")
    ap.add_argument("--patch-rpc", action="store_true",
                    help="rewrite frida:rpc. WARNING: hangs '-f' spawn unless you "
                         "ALSO patch the host client (frida/core.py, 17.x: "
                         "frida/__init__.py) to the same "
                         "tag - server-only leaves host<->agent RPC mismatched. "
                         "See README. Leave off unless you know you need it.")
    ap.add_argument("--aggressive", action="store_true",
                    help="everything above plus bare 'frida' leftovers. Expect "
                         "breakage: this hits frida.Error.* wire strings and the "
                         "Frida JS global that scripts call.")
    ap.add_argument("--keep", action="append", default=[], metavar="TOKEN",
                    help="leave this token untouched (repeatable; as --list-detections / the "
         "indicator table show it, e.g. frida-agent, gmain)")
    ap.add_argument("--max-port-sites", type=int, default=16,
                    help="refuse --patch-port above this many hits (default: 16)")
    ap.add_argument("--force", action="store_true",
                    help="proceed past the port-site safety limit")
    ap.add_argument("--check", action="store_true",
                    help="scan and report only, write nothing")
    ap.add_argument("--patch-exports", action="store_true",
                    help="iOS .deb only: rename the agent entrypoint "
                         "frida_agent_main in the server, the agent's export trie "
                         "and its symbol table together (trie walk verified)")
    ap.add_argument("--quiet-agent", nargs="?", const="off", choices=("off", "handler-only"),
                    help="iOS agent: start without Gum's exceptor (signal/sigaction hooks, "
                         "crash-signal handlers, 17.x per-thread exception ports + "
                         "gum-exception-server thread) and without the exit monitor "
                         "(exit/_exit/abort hooks). Cost: a bad memory read in a script "
                         "crashes the app instead of throwing. handler-only (17.x) keeps "
                         "handlers + ports")
    ap.add_argument("--quiet-tsm", action="store_true",
                    help="with --quiet-agent: also drop the thread-suspend monitor "
                         "(task_threads/thread_suspend/thread_resume hooks); Frida's "
                         "(renamed) threads become visible to task_threads()")
    ap.add_argument("--quiet-unwind", action="store_true",
                    help="with --quiet-agent, 17.x: also drop the unwind broker "
                         "(_dyld_find_unwind_sections hook); C++/ObjC exceptions "
                         "unwinding through hooked frames may terminate()")
    ap.add_argument("--listen-unix", action="store_true",
                    help="iOS .deb: listen on a unix socket in a root-only 0700 directory "
                         "instead of TCP (no port to probe or sweep); reach it with "
                         "ssh -L as root (needs an SSH key for root)")
    ap.add_argument("--token", nargs="?", const="",
                    help="iOS .deb or Gadget: require this auth token (random if "
                         "omitted); pass "
                         "the same --token to frida/frida-ps")
    ap.add_argument("--ws-origin", nargs="?", const="", metavar="ORIGIN",
                    help="iOS .deb or Gadget: require this WebSocket Origin (random if "
                         "omitted) - "
                         "a /ws probe then gets 403 instead of 101; pass --origin to "
                         "frida")
    ap.add_argument("--forward", metavar="LPORT[:RPORT]",
                    help="iOS: forward 127.0.0.1:LPORT to the USB device's RPORT "
                         "over usbmuxd (like iproxy) and exit on Ctrl-C")
    ap.add_argument("--list-detections", nargs="?", const="android",
                    choices=("android", "ios"),
                    help="print the anti-Frida check catalog (android, the "
                         "default, or ios) and exit")
    ap.add_argument("--push", action="store_true",
                    help="Android only: adb push the result and chmod it")
    ap.add_argument("--package",
                    help="Android only: app package shown in the printed example "
                         "commands (default: com.example.app)")
    args = ap.parse_args()
    # Line-buffer stdout so `[*]` progress and stderr `[!]` errors stay in order
    # when the output is piped or tee'd to a log.
    sys.stdout.reconfigure(line_buffering=True)
    # Validate before any download/decompress, not after 100+ MB of work.
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", args.name) or args.name in (".", ".."):
        ap.error("--name must be 1-64 characters of [A-Za-z0-9._+-] (it becomes a "
                 "file name, a package path and a dpkg field)")
    if args.port is not None and not PORT_MIN <= args.port <= PORT_MAX:
        ap.error("--port must be %d-%d (5 digits, so the ASCII literal "
                 "stays the same length)" % (PORT_MIN, PORT_MAX))

    if (args.quiet_tsm or args.quiet_unwind) and not args.quiet_agent:
        ap.error("--quiet-tsm / --quiet-unwind only apply with --quiet-agent")
    if args.token == "":                    # bare --token / --ws-origin: generate one
        args.token = secrets.token_hex(16)
    if args.ws_origin == "":
        args.ws_origin = "https://%s.local" % secrets.token_hex(6)
    _keep, unknown = resolve_keep(args.keep)
    if unknown:
        ap.error("--keep: unknown token(s) %s - use a name from the indicator table, "
                 "e.g. frida-agent or gmain" % ", ".join(unknown))

    if args.forward:
        return usbmux_forward(args.forward)

    if args.list_detections:
        if args.list_detections == "ios":
            print_ios_detections()
        else:
            print_detections()
        return 0

    # ---- fetch (optional) ------------------------------------------------
    if args.fetch:
        if args.binary:
            ap.error("give a binary OR --fetch, not both")
        if not args.arch:
            ap.error("--fetch requires --arch (one of %s)"
                     % ", ".join(FRIDA_ANDROID_ARCHES + tuple(IOS_ARCHES)))
        try:
            if args.arch in IOS_ARCHES:
                args.binary = fetch_ios(args.fetch, args.arch)
            else:
                args.binary = fetch_server(args.fetch, args.arch)
        except Exception as exc:
            print("[!] %s" % exc, file=sys.stderr)
            return 1
        if args.arch in IOS_ARCHES:
            kind = sniff_path(args.binary)
            if kind not in ("deb", "macho"):
                print("[!] the download %s is not a .deb or Mach-O - delete it and "
                      "fetch again" % args.binary, file=sys.stderr)
                return 1
            return main_ios(args, ap, args.binary, kind)
    elif args.arch:
        ap.error("--arch only applies with --fetch")
    if not args.binary:
        ap.error("give a frida-server path, or --fetch VERSION --arch ARCH "
                 "(or --list-detections)")

    # iOS inputs (.deb, Mach-O, gzipped gadget) take their own path; an ELF (or
    # an .xz of one) continues below.
    try:
        kind = sniff_path(args.binary)
    except OSError:
        kind = "unknown"              # load_binary below reports the real error
    if kind in ("deb", "macho"):
        return main_ios(args, ap, args.binary, kind)
    if args.patch_exports:
        ap.error("--patch-exports is iOS-only (an Android agent's exports live in "
                 "a protected .dynsym/hash table)")
    if (args.quiet_agent or args.listen_unix or args.token is not None
            or args.ws_origin is not None):
        ap.error("--quiet-agent / --listen-unix / --token / --ws-origin are iOS "
                 "options (on Android pass -l unix:... / --token / --origin to the "
                 "server command line yourself)")

    # ---- load ------------------------------------------------------------
    try:
        data = load_binary(args.binary)
        elf = ElfInfo(data)
    except Exception as exc:
        print("[!] %s" % exc, file=sys.stderr)
        return 1

    # A --fetch download names the arch in its URL; make sure the bytes agree.
    if args.arch and elf.arch != args.arch:
        print("[!] fetched arch %s but the binary is %s - aborting"
              % (args.arch, elf.arch), file=sys.stderr)
        return 1

    buf = bytearray(data)
    print("[*] %s" % args.binary)
    print("    arch    : %s (%d-bit)" % (elf.arch, 64 if elf.is64 else 32))
    print("    size    : %d bytes" % len(data))
    print("    sha256  : %s" % sha256(data))
    text_desc = ("0x%x-0x%x" % elf.text if elf.text
                 else "not found (section headers stripped) - immediate scan will "
                      "cover the whole file")
    print("    .text   : %s" % text_desc)

    # ---- port + tiers ----------------------------------------------------
    _seed_val, rng, port = derive_seed_port(args)
    _tiers, selected = select_patterns(
        args, PATTERNS,
        "--aggressive rewrites EVERY bare 'frida', which includes the "
        "D-Bus wire names (re.frida.*, /re/frida/*) and frida:rpc. A STOCK "
        "host client then cannot talk to this server (it fails with 'ensure "
        "that major versions match'), so you need a matching host-side patch "
        "to use the result. The V8 snapshot, the agent entrypoint and the "
        "zymbiote payload are protected automatically, so --aggressive does not "
        "soft-reboot a device or break spawn - but prefer "
        "--patch-signatures unless you specifically need the wire rename.")

    # ---- protected regions ----------------------------------------------
    # Never rewrite a string that lands in a symbol/hash/reloc/code region of
    # the main binary or of any embedded per-arch agent - doing so corrupts the
    # agent and makes spawn (`-f`) crash in the bootstrapper while `frida-ps`
    # still works.
    sym_prot = protected_ranges(data)
    never = never_touch_ranges(data)
    prot = _merge(sym_prot + never)
    prot_starts = [s for s, _ in prot]
    n_agents = max(0, len(find_embedded_elf_bases(data)) - 1)
    print("\n[*] protected %d symbol/hash/reloc/code region(s) across the main "
          "binary + %d embedded agent(s); string hits there are skipped."
          % (len(sym_prot), n_agents))
    if never:
        print("[*] protected %d never-touch span(s) (V8 snapshot version/embedder,"
              " agent entrypoint, zymbiote payload) - editing these would "
              "soft-reboot a device or break spawn." % len(never))

    # ---- detection-token presence (for an honest coverage report) --------
    # Scan the ORIGINAL bytes for every token any detection depends on, whether
    # or not its tier is enabled this run, so the coverage report can tell
    # "already clean / not in this build" from "needs another flag". Hits inside
    # a protected region don't count - they are never rewritten.
    found_tokens = set()
    for t in DETECTION_SCAN_TOKENS:
        if any(not overlaps_protected(prot, prot_starts, h, len(t))
               for h in find_all(data, t)):
            found_tokens.add(t)

    # ---- scan + patch strings -------------------------------------------
    print("\n[*] string indicators")
    print("    %-18s %-18s %5s %5s  %s"
          % ("token", "replacement", "hits", "skip", "role"))
    total = 0
    total_skipped = 0
    patched_tokens = set()
    for token, _tier, functional, desc in selected:
        all_hits = find_all(buf, token)
        hits = [h for h in all_hits
                if not overlaps_protected(prot, prot_starts, h, len(token))]
        skipped = len(all_hits) - len(hits)
        total_skipped += skipped
        if not hits:
            print("    %-18s %-18s %5d %5d  %s"
                  % (disp(token), "-", 0, skipped, desc))
            continue
        repl = make_replacement(token, rng)
        for off in hits:
            buf[off:off + len(token)] = repl
        total += len(hits)
        patched_tokens.add(token)
        mark = "*" if functional else " "
        print("    %-18s %-18s %5d %5d %s %s"
              % (disp(token), disp(repl), len(hits), skipped, mark, desc))
        if functional and skipped:
            print("    %-18s   ^ %d occurrence(s) left inside a protected agent/"
                  "symbol region; the runtime path resolves from the patched "
                  "copies, so spawn stays intact." % ("", skipped))
    print("    (* = functionally resolved at runtime; every occurrence gets the "
          "same replacement)")
    if total_skipped:
        print("    (skip = occurrences inside a protected agent symbol/code "
              "region, left intact to keep spawn working)")

    if total == 0:
        print("\n[!] zero indicators found. This binary is already patched, or "
              "it is packed/compressed and the strings are not literal.")

    # ---- port patching ---------------------------------------------------
    # Counters kept separate on purpose: only a rewritten CONTROL-port
    # instruction immediate actually moves the port the server binds to, so only
    # that (and only for a NON-default port) may drop the -l flag later. ASCII
    # (help text) hits must never make the tool claim the port is "compiled in".
    # There is no cluster pass: frida-server never binds a cluster listener
    # (see DEFAULT_CLUSTER_PORT), so moving 27052 would patch dead library code.
    ascii_patched = ctrl_imm_patched = 0
    if args.patch_port:
        print("\n[*] default-port rewrite  %d -> %d" % (DEFAULT_CONTROL_PORT, port))
        scan_lo, scan_hi = (elf.text if elf.text else (0, len(buf)))
        # The file's .text also contains the embedded per-arch agents; an
        # opcode+immediate pattern can collide with an unrelated constant in
        # agent code, and overwriting that corrupts the agent (spawn dies). So
        # scan main-server code only: .text minus every embedded agent's extent.
        code_segments = _subtract([(scan_lo, scan_hi)], agent_extents(data))
        # Snapshot the search space ONCE, before any write, then plan every site
        # against the pre-write bytes and apply after - so the scan never sees a
        # half-rewritten buffer.
        segs = [(lo, bytes(buf[lo:hi])) for lo, hi in code_segments]
        ascii_sites = []   # (off, new5)
        imm_sites = []     # (insn_off, poff, new_bytes, tag)
        if port not in FRIDA_PROBED_PORTS:    # moving 27042 to a probed port gains nothing
            # ASCII literal (help/usage text) - cosmetic, never the bind port.
            # Length-preserving (5 digits), stand-alone digits, skip protected.
            asc_old, asc_new = str(DEFAULT_CONTROL_PORT).encode(), str(port).encode()
            for off in find_all(buf, asc_old):
                if overlaps_protected(prot, prot_starts, off, 5):
                    continue
                before = buf[off - 1:off]
                after = buf[off + 5:off + 6]
                if (before and before.isdigit()) or (after and after.isdigit()):
                    continue
                ascii_sites.append((off, asc_new))

            # Instruction immediates, MAIN-SERVER code only, opcode-anchored per
            # arch (see port_encodings), so a data word or an unrelated insn that
            # merely contains `imm` is never overwritten.
            sites = port_imm_sites(elf.arch, DEFAULT_CONTROL_PORT, port, segs)
            if len(sites) > args.max_port_sites and not args.force:
                print("    [!] %d immediate sites for %d - above --max-port-sites "
                      "(%d); skipped. Re-run with --force to patch anyway, or "
                      "just use the -l flag."
                      % (len(sites), DEFAULT_CONTROL_PORT, args.max_port_sites))
            else:
                imm_sites = sites

        # Apply (every site was located against the pre-write snapshot).
        for off, new5 in ascii_sites:
            buf[off:off + 5] = new5
            ascii_patched += 1
            print("    ascii     0x%08x  control (cosmetic)" % off)
        for insn_off, poff, wbytes, tag in imm_sites:
            buf[insn_off + poff:insn_off + poff + len(wbytes)] = wbytes
            ctrl_imm_patched += 1
            print("    %-9s 0x%08x  control" % (tag, insn_off))

        if port in FRIDA_PROBED_PORTS:
            print("    skipped - %d is a port detectors probe (see the warning above)"
                  % port)
        elif ascii_patched + ctrl_imm_patched == 0:
            print("    no default-port sites found - the -l flag below is the "
                  "authoritative way to move the port.")
        elif ctrl_imm_patched == 0:
            print("    [!] no CONTROL-port instruction immediate was rewritten "
                  "(%d ascii hit(s) only); the compiled-in bind port is UNCHANGED"
                  " - you must still pass -l 127.0.0.1:%d."
                  % (ascii_patched, port))
    else:
        print("\n[*] default port left at %d in the binary; the -l flag below "
              "moves the listener to %d." % (DEFAULT_CONTROL_PORT, port))

    # Dropping -l is justified only by a real control-port immediate rewrite to a
    # NON-default port (a default port can't beat the default-port probe anyway).
    port_compiled_in = (ctrl_imm_patched > 0 and port not in FRIDA_PROBED_PORTS)

    # ---- verify ----------------------------------------------------------
    out = bytes(buf)
    print("\n[*] verification")
    ok = True
    if len(out) != len(data):
        print("    [!] SIZE CHANGED %d -> %d" % (len(data), len(out)))
        ok = False
    else:
        print("    size unchanged           %d bytes" % len(out))
    print("    output sha256            %s" % sha256(out))
    try:
        ElfInfo(out)
        print("    ELF header still valid   yes")
    except Exception as exc:
        print("    [!] ELF header broken: %s" % exc)
        ok = False

    # Residual = a patchable (non-protected) occurrence that survived. Hits
    # inside protected agent symbol/code regions are left on purpose and must
    # NOT count as a failure.
    residual = []
    for token, _tier, _fn, _d in selected:
        live = [h for h in find_all(out, token)
                if not overlaps_protected(prot, prot_starts, h, len(token))]
        if live:
            residual.append("%s x%d" % (disp(token), len(live)))
    print("    patched tokens remaining %s"
          % (", ".join(residual) if residual else "none"))
    if residual:
        ok = False

    for probe in RESIDUAL_PROBES:
        n = len(find_all(out, probe))
        if n:
            note = "" if args.aggressive else "  (use --aggressive to strip)"
            if probe in (b"gum_", b"Gum"):
                note = "  (needs a source rebuild to remove safely)"
            print("    residual %-6s          x%d%s" % (probe.decode(), n, note))

    # ---- coverage --------------------------------------------------------
    # A binary vector is "covered" only when every one of its indicator tokens
    # that is actually present in THIS build was patched. A token present but
    # left intact (its tier wasn't enabled, or it was --kept) downgrades the
    # vector to "partial" and names the flag that would finish it.
    token_tier = {p[0]: p[1] for p in PATTERNS}
    print("\n[*] detection coverage")
    for d in DETECTIONS:
        did = d["id"]
        if d["fix"] == "runtime":
            print("    %-22s NOT COVERED  needs a Frida-side hook" % did)
            continue
        if did == "default-port-probe":
            if port in FRIDA_PROBED_PORTS:
                state = "NOT COVERED  port %d is one detectors probe (pick another -p)" % port
            else:
                state = ("covered (control port compiled in)" if port_compiled_in
                         else "covered via the -l flag (enable --patch-port to "
                              "compile it in)")
            print("    %-22s %s" % (did, state))
            continue
        state = token_coverage(DETECTION_TOKENS.get(did, []), found_tokens,
                               patched_tokens, token_tier)
        print("    %-22s %s" % (did, state))

    rc = finish_check(args, ok)
    if rc is not None:
        return rc

    # ---- write -----------------------------------------------------------
    stem = args.binary[:-3] if args.binary.endswith(".xz") else args.binary
    outpath = args.output or stem + "-patched"
    if not write_output(outpath, out):
        return 1
    print("\n[+] wrote %s (mode 755)" % outpath)

    # ---- optional push ---------------------------------------------------
    devpath = "/data/local/tmp/%s" % args.name
    if args.push:
        print("\n[*] pushing to %s" % devpath)
        # adb shell joins its argv with spaces and re-parses it on the device, so
        # pass `su -c '<cmd>'` as ONE shell word - otherwise su receives only
        # "chmod" as its -c argument and "755 <path>" become su's own args.
        chmod = "chmod 755 %s" % shlex.quote(devpath)
        su_chmod = "su -c " + shlex.quote(chmod)
        for cmd in (["adb", "push", outpath, devpath],
                    ["adb", "shell", su_chmod]):
            try:
                r = subprocess.run(cmd, capture_output=True, text=True)
            except OSError as exc:
                print("[!] %s: %s (is adb installed?)" % (cmd[0], exc), file=sys.stderr)
                return 1
            if r.returncode != 0:
                print("[!] %s\n    %s" % (" ".join(cmd), r.stderr.strip()), file=sys.stderr)
                return 1
        print("    ok")

    # ---- how to drive it -------------------------------------------------
    print("""
==============================================================
  PORT : %d
  NAME : %s      -> %s
==============================================================

  # 1. stage it
  adb push %s %s
  adb shell "su -c 'chmod 755 %s'"

  # 2. start it (%s)
  adb shell "su -c '%s%s -D'"

  # 3. forward and drive
  adb forward tcp:%d tcp:%d
  frida-ps -H 127.0.0.1:%d                   # all processes
  frida-ps -H 127.0.0.1:%d -a                # running apps
  frida-ps -H 127.0.0.1:%d -ai               # installed apps (package names for -f)
  frida -H 127.0.0.1:%d -f %s -l bypass.js
""" % (port,
       args.name, devpath,
       outpath, devpath,
       devpath,
       "port compiled in - no -l needed (fallback: -l 127.0.0.1:%d)" % port
       if port_compiled_in else "the -l flag is what moves the port",
       devpath, "" if port_compiled_in else " -l 127.0.0.1:%d" % port,
       port, port,
       port, port, port,
       port, args.package or "com.example.app"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        # outputs are written atomically, so none is ever left half-written
        print("\n[!] interrupted", file=sys.stderr)
        sys.exit(130)
