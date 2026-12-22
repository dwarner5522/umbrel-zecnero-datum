#!/usr/bin/env python3
"""
zmr-solo-stratum: a solo-mining stratum server for Zecnero (ZMR).

It takes block templates from a local zecnerod (getblocktemplate over JSON-RPC),
hands out work to xmrig-style miners (or to zmr-proxy) over stratum, checks the
shares they send back, and submits any share that meets the network target as a
block (submitblock). Every block pays zecnerod's own [mining] miner_address; the
login a miner sends only names the worker.

Standard library only, Python 3.8+.

Zecnero facts it relies on (checked against zecnerod's source and a mainnet block):
  * Header: version(4 LE) | prev hash(32) | merkle root(32) | block commitments(32)
    | time(4 LE) | bits(4 LE) | nonce(32) | solution size (always 0x00).
    The proof-of-work input is the first 140 bytes. The block hash is SHA256d of all 141.
  * The miner varies the nonce's first 4 bytes (header bytes 108..111). This server
    puts a per-connection extra nonce in bytes 112..119, so no two miners repeat work.
  * rx/zecnero2 (NU2 and later): the value compared with the target is
    Blake2b-256(blob || H), where H is the RandomX v2 hash. The miner sends that value
    as "result" and H as "commitment". rx/zecnero (before NU2): "result" is H itself.
  * Hashes and targets are 256-bit little-endian integers; a share is valid when its
    value is <= the target.
"""

import argparse
import asyncio
import base64
import collections
import ctypes
import hashlib
import itertools
import json
import logging
import logging.handlers
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

VERSION = "1.1.0"
log = logging.getLogger("zmr-solo")

BLOB_LEN = 140                  # proof-of-work input: the header before solutionSize
NONCE_OFFSET = 108              # miner nonce, 4 bytes, little-endian
EXTRANONCE_OFFSET = 112         # this server's per-connection extra nonce, 8 bytes
DIFF1 = 0xFFFFFFFFFFFFFFFF      # xmrig: difficulty = DIFF1 / target64

DEFAULTS = {
    "bind": [{"host": "0.0.0.0", "port": 3335}],
    "node": {
        "rpc-url": "http://127.0.0.1:8732/",
        "cookie-path": "~/.cache/zebra/.cookie",
        "rpc-user": None,
        "rpc-password": None,
        "timeout": 15,
    },
    # zecnerod run by this program: it writes zecnerod's config, starts the node, restarts
    # it if it stops, and shuts it down cleanly. With "manage": false it uses a node that
    # is already running, at "node" above.
    "zecnerod": {
        "manage": False,
        "binary": "bin/zecnerod",        # relative to this program's folder, or absolute
        "network": "Mainnet",            # Mainnet, Testnet or Regtest
        "miner-address": None,           # every block pays this address
        "data-dir": "~/.cache/zecnerod", # chain state, peer cache and RPC cookie
        "rpc-port": None,                # None: the network's port (Mainnet 8732)
        "p2p-port": None,                # None: the network's port (Mainnet 8733)
        "p2p-listen": "[::]",            # "127.0.0.1" accepts no inbound peers
        "config-file": None,             # use this zecnerod.toml instead of writing one
        "log-file": "~/logs/zecnerod.log",
        "restart-delay": 15,
        "stop-timeout": 120,
    },
    "long-poll": True,               # wait on getblocktemplate's longpollid
    "poll-interval": 2,              # seconds between template polls when not long polling
    "job-refresh": 30,               # resend work at least this often (fresh time field)
    "start-difficulty": 20000,       # for a worker not seen before; vardiff adjusts it from there
    "min-difficulty": 500,
    "max-difficulty": 0,             # 0: no cap below the network difficulty
    "vardiff": {"enabled": True, "target-time": 30, "retarget-time": 90, "variance": 0.3},
    "randomx-lib": None,             # path to the Zecnero librandomx.so: verifies shares
    "randomx-jit": True,             # about 6x faster on an RK3588; False uses the interpreter
    "verify": "all",                 # with randomx-lib: "all" shares or only "blocks"
    "max-connections": 256,
    "max-invalid-shares": 25,        # disconnect a miner after this many in a row
    "idle-timeout": 600,             # disconnect a miner silent for this long
    "http": {"enabled": True, "host": "127.0.0.1", "port": 8082, "access-token": None},
    "blocks-file": "~/logs/zmr-solo-blocks.jsonl",
    "log-file": "~/logs/zmr-solo-stratum.log",
    "verbose": False,
}


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def merge(defaults, override):
    out = dict(defaults)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = v
    return out


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def hash_from_display(h):
    """RPC hashes are shown byte-reversed; the header stores them in internal order."""
    b = bytes.fromhex(h)
    if len(b) != 32:
        raise ValueError("not a 32-byte hash: %r" % h)
    return b[::-1]


def bits_to_target(bits):
    exp, mant = bits >> 24, bits & 0x007FFFFF
    return mant << (8 * (exp - 3)) if exp > 3 else mant >> (8 * (3 - exp))


def diff_to_target64(diff):
    return max(1, DIFF1 // max(1, int(diff)))


def target64_hex(t64):
    return struct.pack("<Q", min(t64, DIFF1)).hex()


def target_to_diff(target):
    """xmrig-style difficulty of a 256-bit target."""
    return DIFF1 / max(1, target >> 192)


def is_hex(s, length=None):
    if not isinstance(s, str) or (length is not None and len(s) != length):
        return False
    try:
        bytes.fromhex(s)
        return len(s) % 2 == 0
    except ValueError:
        return False


def fmt_hashrate(h):
    for unit in ("H/s", "kH/s", "MH/s", "GH/s"):
        if h < 1000:
            return "%.2f %s" % (h, unit)
        h /= 1000.0
    return "%.2f TH/s" % h


# --------------------------------------------------------------------------- #
# zecnerod JSON-RPC
# --------------------------------------------------------------------------- #
class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__("%s (code %s)" % (message, code))
        self.code = code
        self.message = message


class NodeRpc:
    """Blocking JSON-RPC client; called from worker threads."""

    def __init__(self, cfg):
        self.url = cfg["rpc-url"]
        self.cookie_path = os.path.expanduser(cfg["cookie-path"]) if cfg.get("cookie-path") else None
        self.user, self.password = cfg.get("rpc-user"), cfg.get("rpc-password")
        self.timeout = cfg.get("timeout", 15)
        self.ids = itertools.count(1)
        self._auth = None

    def _auth_header(self, reload=False):
        if self.user is not None:
            cred = "%s:%s" % (self.user, self.password or "")
        elif self.cookie_path:
            if self._auth and not reload:
                return self._auth
            try:
                with open(self.cookie_path) as f:
                    cred = f.read().strip()
            except OSError as e:
                raise RpcError(-1, "cannot read the RPC cookie %s: %s" % (self.cookie_path, e))
        else:
            return None
        self._auth = "Basic " + base64.b64encode(cred.encode()).decode()
        return self._auth

    def call(self, method, params=None, timeout=None):
        body = json.dumps({"jsonrpc": "2.0", "id": next(self.ids), "method": method,
                           "params": params if params is not None else []}).encode()
        for attempt in (0, 1):
            req = urllib.request.Request(self.url, data=body, headers={"content-type": "application/json"})
            auth = self._auth_header(reload=attempt > 0)
            if auth:
                req.add_header("Authorization", auth)
            try:
                with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                    reply = json.loads(r.read())
                break
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    continue  # zecnerod writes a new cookie at every start
                try:
                    reply = json.loads(e.read())
                    break
                except Exception:
                    raise RpcError(-1, "HTTP %s from zecnerod" % e.code)
            except (socket.timeout, TimeoutError) as e:
                raise RpcError(-2, "zecnerod did not answer %s in time" % method)
            except (urllib.error.URLError, OSError, ValueError) as e:
                if isinstance(getattr(e, "reason", None), (socket.timeout, TimeoutError)):
                    raise RpcError(-2, "zecnerod did not answer %s in time" % method)
                raise RpcError(-1, "cannot reach zecnerod at %s: %s" % (self.url, getattr(e, "reason", e)))
        if reply.get("error"):
            err = reply["error"]
            raise RpcError(err.get("code"), err.get("message"))
        return reply.get("result")


# --------------------------------------------------------------------------- #
# block templates
# --------------------------------------------------------------------------- #
class Template:
    def __init__(self, gbt):
        self.raw = gbt
        self.height = int(gbt["height"])
        self.version = int(gbt["version"])
        self.prev_display = gbt["previousblockhash"]
        self.prev = hash_from_display(gbt["previousblockhash"])
        roots = gbt.get("defaultroots") or {}
        self.merkle = hash_from_display(roots.get("merkleroot") or gbt["merkleroot"])
        self.commitments = hash_from_display(roots.get("blockcommitmentshash") or gbt["blockcommitmentshash"])
        self.bits = int(gbt["bits"], 16)
        self.target = int(gbt["target"], 16)
        if self.target != bits_to_target(self.bits):
            log.debug("template target %s does not match bits %s; using target", gbt["target"], gbt["bits"])
        self.cur_time = int(gbt["curtime"])
        self.min_time = int(gbt.get("mintime", 0))
        self.max_time = int(gbt.get("maxtime", 2 ** 32 - 1))
        self.seed_hash = gbt["seedhash"]
        if not is_hex(self.seed_hash, 64):
            raise ValueError("template seedhash is not a 32-byte hash")
        self.algo = gbt.get("algo") or "rx/zecnero"
        self.long_poll_id = gbt.get("longpollid")
        self.coinbase = bytes.fromhex(gbt["coinbasetxn"]["data"])
        self.txs = [bytes.fromhex(t["data"]) for t in gbt.get("transactions", [])]
        self.fetched = time.time()
        self.network_diff = target_to_diff(self.target)

    def header_time(self, now=None):
        t = int(now if now is not None else time.time())
        return max(self.min_time, min(self.max_time, max(t, self.cur_time)))

    def blob(self, ntime, extranonce):
        """The 140-byte proof-of-work input, nonce bytes 108..111 zero."""
        nonce = bytes(4) + extranonce + bytes(32 - 4 - len(extranonce))
        out = (struct.pack("<I", self.version) + self.prev + self.merkle + self.commitments
               + struct.pack("<I", ntime) + struct.pack("<I", self.bits) + nonce)
        assert len(out) == BLOB_LEN
        return out

    def block(self, pow_input):
        """The full serialized block for a solved 140-byte header prefix."""
        return (pow_input + b"\x00" + compact_size(1 + len(self.txs)) + self.coinbase
                + b"".join(self.txs))


# --------------------------------------------------------------------------- #
# optional RandomX share verification (Zecnero fork of RandomX, via ctypes)
# --------------------------------------------------------------------------- #
class RandomXVerifier:
    FLAG_JIT = 8
    FLAG_V2 = 128

    def __init__(self, path, jit=False):
        lib = ctypes.CDLL(os.path.expanduser(path))
        lib.randomx_get_flags.restype = ctypes.c_int
        lib.randomx_alloc_cache.restype = ctypes.c_void_p
        lib.randomx_alloc_cache.argtypes = [ctypes.c_int]
        lib.randomx_init_cache.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        lib.randomx_release_cache.argtypes = [ctypes.c_void_p]
        lib.randomx_create_vm.restype = ctypes.c_void_p
        lib.randomx_create_vm.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        lib.randomx_destroy_vm.argtypes = [ctypes.c_void_p]
        lib.randomx_calculate_hash.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        self.lib = lib
        flags = lib.randomx_get_flags()
        if not jit:
            flags &= ~self.FLAG_JIT
        self.base_flags = flags & ~self.FLAG_V2
        self.lock = threading.Lock()
        self.key = None
        self.cache = None
        self.vms = {}
        self._self_test()

    def _self_test(self):
        # Zecnero salt check vectors from zecnerod (zebra-chain/src/work/randomx.rs)
        v1 = self.hash(False, b"test key 000", b"This is a test")
        v2 = self.hash(True, b"test key 000", b"This is a test")
        if v1.hex() != "a4c457755a563a04935ec009f7e207935a25a8474d7ae50e03ecab7768a02daf":
            raise RuntimeError("this librandomx is not the Zecnero fork (wrong rx/zecnero test hash)")
        if v2.hex() != "2edbf5f4b3ab9dae56600a72ab3b2177ff1816044e98a669b098459189460e67":
            raise RuntimeError("this librandomx has no Zecnero RandomX v2 (wrong rx/zecnero2 test hash)")

    def hash(self, v2, key, data):
        with self.lock:
            if key != self.key:
                for vm in self.vms.values():
                    self.lib.randomx_destroy_vm(vm)
                self.vms = {}
                if self.cache:
                    self.lib.randomx_release_cache(self.cache)
                self.cache = self.lib.randomx_alloc_cache(self.base_flags)
                if not self.cache:
                    raise RuntimeError("randomx_alloc_cache failed")
                self.lib.randomx_init_cache(self.cache, key, len(key))
                self.key = key
            vm = self.vms.get(v2)
            if vm is None:
                vm = self.lib.randomx_create_vm(self.base_flags | (self.FLAG_V2 if v2 else 0), self.cache, None)
                if not vm:
                    raise RuntimeError("randomx_create_vm failed")
                self.vms[v2] = vm
            out = ctypes.create_string_buffer(32)
            self.lib.randomx_calculate_hash(vm, data, len(data), out)
            return out.raw


def pow_value(algo, blob, result, commitment):
    """Check the share's internal consistency and return the 32-byte value compared
    with the target, and the RandomX hash it claims. Raises ValueError."""
    if algo == "rx/zecnero2":
        if commitment is None:
            raise ValueError("rx/zecnero2 share without commitment")
        if hashlib.blake2b(blob + commitment, digest_size=32).digest() != result:
            raise ValueError("result is not Blake2b(blob || commitment)")
        return result, commitment
    return result, result


# --------------------------------------------------------------------------- #
# miners
# --------------------------------------------------------------------------- #
class Job:
    __slots__ = ("id", "template", "blob", "ntime", "diff", "target64", "nonces", "created")

    def __init__(self, jid, template, blob, ntime, diff):
        self.id = jid
        self.template = template
        self.blob = blob
        self.ntime = ntime
        self.diff = diff
        self.target64 = diff_to_target64(diff)
        self.nonces = set()
        self.created = time.monotonic()


class Stats:
    def __init__(self):
        self.started = time.time()
        self.accepted = 0
        self.rejected = 0
        self.invalid = 0
        self.blocks = []            # dicts of found blocks
        self.workers = {}           # name -> dict
        self.share_window = collections.deque()   # (time, diff)

    def worker(self, name):
        w = self.workers.get(name)
        if w is None:
            w = self.workers[name] = {"name": name, "accepted": 0, "rejected": 0, "invalid": 0,
                                      "hashes": 0, "last_share": 0, "blocks": 0, "connections": 0,
                                      "window": collections.deque()}
        return w

    def add_share(self, name, diff):
        now = time.time()
        self.accepted += 1
        self.share_window.append((now, diff))
        w = self.worker(name)
        w["accepted"] += 1
        w["hashes"] += diff
        w["last_share"] = now
        w["window"].append((now, diff))

    @staticmethod
    def rate(window, seconds, started):
        now = time.time()
        while window and window[0][0] < now - 3600:
            window.popleft()
        span = min(seconds, max(1.0, now - started))
        return sum(d for t, d in window if t >= now - seconds) / span


class Miner:
    def __init__(self, server, reader, writer, sid):
        self.server = server
        self.reader = reader
        self.writer = writer
        self.sid = sid
        self.peer = writer.get_extra_info("peername") or ("?", 0)
        self.ip = self.peer[0]
        self.name = "%s:%s" % (self.peer[0], self.peer[1])
        self.login = None
        self.agent = ""
        self.algos = []
        self.jobs = collections.OrderedDict()
        self.job_seq = itertools.count(1)
        self.diff = server.cfg["start-difficulty"]
        self.fixed_diff = False
        self.bad_in_row = 0
        self.last_seen = time.monotonic()
        self.connected = time.time()
        self.vd_shares = 0
        self.vd_since = time.monotonic()
        self.extranonce = struct.pack("<I", sid)
        self.closed = False

    # ---- io --------------------------------------------------------------- #
    async def send(self, obj):
        if self.closed:
            return
        try:
            self.writer.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())
            await asyncio.wait_for(self.writer.drain(), 30)
        except (OSError, asyncio.TimeoutError, ConnectionError):
            self.close()

    async def reply(self, rid, result=None, error=None):
        msg = {"id": rid, "jsonrpc": "2.0", "error": None, "result": result}
        if error is not None:
            msg["error"] = {"code": -1, "message": error}
            msg["result"] = None
        await self.send(msg)

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.writer.close()
            except Exception:
                pass

    # ---- jobs ------------------------------------------------------------- #
    def make_job(self, template):
        # the extra nonce is per connection and per job, so a job never repeats work
        seq = next(self.job_seq)
        extranonce = self.extranonce + struct.pack("<I", seq)
        ntime = template.header_time()
        net_diff = template.network_diff
        diff = min(self.diff, net_diff)
        if self.server.cfg["max-difficulty"]:
            diff = min(diff, self.server.cfg["max-difficulty"])
        diff = max(1, int(diff))
        jid = "%x%04x" % (self.sid, seq)
        job = Job(jid, template, template.blob(ntime, extranonce), ntime, diff)
        self.jobs[jid] = job
        while len(self.jobs) > 16:
            self.jobs.popitem(last=False)
        return job

    def job_params(self, job):
        return {"job_id": job.id, "blob": job.blob.hex(), "target": target64_hex(job.target64),
                "algo": job.template.algo, "height": job.template.height,
                "seed_hash": job.template.seed_hash}

    async def push_job(self, template):
        if self.login is None or self.closed:
            return
        job = self.make_job(template)
        await self.send({"jsonrpc": "2.0", "method": "job", "params": self.job_params(job)})

    # ---- vardiff ---------------------------------------------------------- #
    def vardiff_tick(self):
        """Return True when the difficulty changed and a new job should go out."""
        vd = self.server.cfg["vardiff"]
        if self.fixed_diff or not vd.get("enabled"):
            return False
        elapsed = time.monotonic() - self.vd_since
        if elapsed < vd["retarget-time"] and self.vd_shares < 20:
            return False
        if self.vd_shares == 0:
            new = self.diff / 2.0          # nothing in a whole retarget window
        else:
            per_share = elapsed / self.vd_shares
            ratio = vd["target-time"] / per_share
            if abs(1 - ratio) < vd.get("variance", 0.3):
                self.vd_shares, self.vd_since = 0, time.monotonic()
                return False
            new = self.diff * max(0.25, min(4.0, ratio))
        new = max(self.server.cfg["min-difficulty"], int(new))
        if self.server.cfg["max-difficulty"]:
            new = min(new, self.server.cfg["max-difficulty"])
        tpl = self.server.template
        if tpl:      # a share never needs to be harder than a block
            new = max(1, min(new, int(tpl.network_diff)))
        self.vd_shares, self.vd_since = 0, time.monotonic()
        if new == int(self.diff):
            return False
        log.info("%s: difficulty %d -> %d", self.name, self.diff, new)
        self.diff = new
        self.server.remember_diff(self.name, new)
        return True

    # ---- requests --------------------------------------------------------- #
    def _parse_login(self, params):
        login = str(params.get("login") or "")
        password = str(params.get("pass") or "")
        rigid = str(params.get("rigid") or "")
        # fixed difficulty: "address+5000" or "address.worker+5000", or pass "d=5000"
        fixed = None
        if "+" in login:
            login, _, tail = login.rpartition("+")
            if tail.isdigit():
                fixed = int(tail)
        for part in password.replace(";", ",").split(","):
            if part.strip().lower().startswith("d=") and part.strip()[2:].isdigit():
                fixed = int(part.strip()[2:])
        worker = rigid
        if not worker and "." in login:
            worker = login.rpartition(".")[2]
        if not worker:
            worker = login[:24] if login and login.lower() not in ("x", "") else self.ip
        return login, worker[:64], fixed

    async def on_login(self, rid, params):
        template = self.server.template
        if template is None:
            await self.reply(rid, error="no work yet: zecnerod has not given a block template")
            return
        login, worker, fixed = self._parse_login(params)
        self.login = login
        self.name = worker
        self.agent = str(params.get("agent") or "")[:120]
        self.algos = [a for a in params.get("algo") or [] if isinstance(a, str)]
        if fixed:
            self.diff = max(1, fixed)
            self.fixed_diff = True
        elif self.server.cfg["vardiff"].get("enabled"):
            # carry on where vardiff left this worker: starting over on every reconnect makes a
            # fast miner flood the server with easy shares
            self.diff = self.server.worker_diffs.get(self.name, self.diff)
        if self.algos and template.algo not in self.algos:
            log.warning("%s: miner offers %s, but the network needs %s", self.name,
                        ",".join(self.algos), template.algo)
        self.server.stats.worker(self.name)["connections"] += 1
        log.info("%s logged in from %s (%s), difficulty %d%s", self.name, self.ip,
                 self.agent or "no agent", self.diff, " fixed" if self.fixed_diff else "")
        job = self.make_job(template)
        await self.reply(rid, {"id": "%08x" % self.sid, "job": self.job_params(job),
                               "extensions": ["algo", "keepalive"], "status": "OK"})

    async def on_submit(self, rid, params):
        stats = self.server.stats
        job = self.jobs.get(params.get("job_id"))
        if job is None:
            stats.rejected += 1
            stats.worker(self.name)["rejected"] += 1
            await self.reply(rid, error="Unknown job")
            return
        nonce_hex, result_hex = params.get("nonce"), params.get("result")
        com_hex = params.get("commitment")
        if not is_hex(nonce_hex, 8) or not is_hex(result_hex, 64) or (com_hex is not None and not is_hex(com_hex, 64)):
            await self._invalid(rid, "Malformed share")
            return
        if nonce_hex in job.nonces:
            await self._invalid(rid, "Duplicate share")
            return
        job.nonces.add(nonce_hex)

        tpl = job.template
        current = self.server.template
        stale = current is None or current.prev != tpl.prev
        blob = job.blob[:NONCE_OFFSET] + bytes.fromhex(nonce_hex) + job.blob[NONCE_OFFSET + 4:]
        result = bytes.fromhex(result_hex)
        commitment = bytes.fromhex(com_hex) if com_hex else None
        try:
            value, rx_hash = pow_value(tpl.algo, blob, result, commitment)
        except ValueError as e:
            await self._invalid(rid, "Invalid share: %s" % e)
            return

        is_block = int.from_bytes(value, "little") <= tpl.target
        meets_share = int.from_bytes(value[24:], "little") < job.target64 or is_block

        if not meets_share:
            await self._invalid(rid, "Low difficulty share")
            return

        verifier = self.server.verifier
        if verifier and (is_block or self.server.cfg["verify"] == "all") and self.server.can_verify():
            ok = await self.server.verify(tpl, blob, rx_hash)
            if not ok:
                log.error("%s: share failed RandomX verification (job %s nonce %s) - check the miner",
                          self.name, job.id, nonce_hex)
                await self._invalid(rid, "Invalid share: RandomX hash mismatch")
                return

        if is_block and not stale:
            # answer the miner first: submitting and fetching the next template take time
            self.server.spawn(self.server.submit_block(self, tpl, blob, value))
        elif is_block:
            log.warning("%s found a block solution for height %d, but the chain moved on", self.name, tpl.height)

        if stale and not is_block:
            stats.rejected += 1
            stats.worker(self.name)["rejected"] += 1
            self.bad_in_row = 0
            await self.reply(rid, error="Block expired")
            return

        self.bad_in_row = 0
        self.vd_shares += 1
        stats.add_share(self.name, job.diff)
        if self.server.cfg["verbose"]:
            log.info("%s: share accepted, diff %d, height %d", self.name, job.diff, tpl.height)
        await self.reply(rid, {"status": "OK"})
        if self.vardiff_tick():
            await self.push_job(self.server.template)

    async def _invalid(self, rid, why):
        stats = self.server.stats
        stats.invalid += 1
        stats.worker(self.name)["invalid"] += 1
        self.bad_in_row += 1
        log.warning("%s: %s", self.name, why)
        await self.reply(rid, error=why)
        if self.bad_in_row >= self.server.cfg["max-invalid-shares"]:
            log.error("%s: %d bad shares in a row, disconnecting", self.name, self.bad_in_row)
            self.close()

    async def run(self):
        try:
            while not self.closed:
                try:
                    line = await asyncio.wait_for(self.reader.readline(), self.server.cfg["idle-timeout"])
                except asyncio.TimeoutError:
                    log.info("%s: idle for %ds, disconnecting", self.name, self.server.cfg["idle-timeout"])
                    break
                except (ValueError, asyncio.LimitOverrunError):
                    log.warning("%s: line too long, disconnecting", self.name)
                    break
                if not line:
                    break
                self.last_seen = time.monotonic()
                try:
                    msg = json.loads(line)
                    if not isinstance(msg, dict):
                        raise ValueError
                except ValueError:
                    log.warning("%s: not JSON, disconnecting", self.name)
                    break
                method, rid = msg.get("method"), msg.get("id")
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                if method == "login":
                    if self.login is not None:
                        await self.reply(rid, error="already logged in")
                    else:
                        await self.on_login(rid, params)
                elif self.login is None:
                    await self.reply(rid, error="Unauthenticated")
                elif method == "submit":
                    await self.on_submit(rid, params)
                elif method == "keepalived":
                    await self.reply(rid, {"status": "KEEPALIVED"})
                elif method == "getjob":
                    tpl = self.server.template
                    await self.reply(rid, self.job_params(self.make_job(tpl)) if tpl else None)
                else:
                    await self.reply(rid, error="Unsupported method")
        finally:
            self.close()


# --------------------------------------------------------------------------- #
# zecnerod, run as a child process
# --------------------------------------------------------------------------- #
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
NETWORK_PORTS = {"mainnet": (8732, 8733), "testnet": (18732, 18733), "regtest": (18732, 18733)}


def toml_str(v):
    return json.dumps(str(v))       # a JSON string is a valid TOML basic string


class NodeManager:
    """Writes zecnerod's config, runs zecnerod, restarts it when it stops, stops it on exit."""

    def __init__(self, cfg, base_dir):
        self.cfg = cfg
        binary = os.path.expanduser(cfg["binary"])
        self.binary = binary if os.path.isabs(binary) else os.path.join(base_dir, binary)
        self.network = str(cfg["network"]).lower()
        if self.network not in NETWORK_PORTS:
            raise SystemExit("zecnerod.network must be Mainnet, Testnet or Regtest, not %r" % cfg["network"])
        self.data_dir = os.path.expanduser(cfg["data-dir"])
        rpc_default, p2p_default = NETWORK_PORTS[self.network]
        self.rpc_port = int(cfg.get("rpc-port") or rpc_default)
        self.p2p_port = int(cfg.get("p2p-port") or p2p_default)
        self.config_file = (os.path.expanduser(cfg["config-file"]) if cfg.get("config-file")
                            else os.path.join(self.data_dir, "zmr-solo-zecnerod.toml"))
        self.proc = None
        self.stopping = False
        self.started_at = None
        self.restarts = 0
        self.tail = collections.deque(maxlen=30)
        self.status = "not started"
        self.nlog = logging.getLogger("zecnerod")
        self.nlog.propagate = False
        self.nlog.setLevel(logging.INFO)
        if cfg.get("log-file"):
            path = os.path.expanduser(cfg["log-file"])
            try:
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
                fh = logging.handlers.RotatingFileHandler(path, maxBytes=20 * 1024 * 1024, backupCount=3)
            except OSError as e:
                log.warning("cannot write zecnerod's log file %s (%s); not keeping it", path, e)
            else:
                fh.setFormatter(logging.Formatter("%(message)s"))
                self.nlog.addHandler(fh)

    def node_settings(self):
        """The "node" settings that reach this zecnerod's RPC."""
        if self.cfg.get("config-file"):
            return None      # the user's own file decides; keep the "node" section as given
        return {"rpc-url": "http://127.0.0.1:%d/" % self.rpc_port,
                "cookie-path": os.path.join(self.data_dir, ".cookie"),
                "rpc-user": None, "rpc-password": None}

    def write_config(self):
        if self.cfg.get("config-file"):
            if not os.path.exists(self.config_file):
                raise SystemExit("zecnerod.config-file %s does not exist" % self.config_file)
            return
        addr = self.cfg.get("miner-address")
        if not addr or "..." in str(addr) or str(addr).upper().startswith("YOUR"):
            raise SystemExit("set zecnerod.miner-address in config.json to your Zecnero address: "
                             "zecnerod pays every block it builds to that address")
        os.makedirs(self.data_dir, exist_ok=True)
        net = {"mainnet": "Mainnet", "testnet": "Testnet", "regtest": "Regtest"}[self.network]
        text = "\n".join([
            "# Written by zmr-solo-stratum at every start from its config.json; edit that file instead.",
            "[network]",
            "network = %s" % toml_str(net),
            "listen_addr = %s" % toml_str("%s:%d" % (self.cfg.get("p2p-listen") or "[::]", self.p2p_port)),
            "cache_dir = %s" % toml_str(os.path.join(self.data_dir, "network")),
            "",
            "[rpc]",
            "listen_addr = %s" % toml_str("127.0.0.1:%d" % self.rpc_port),
            "enable_cookie_auth = true",
            "cookie_dir = %s" % toml_str(self.data_dir),
            "",
            "[mining]",
            "miner_address = %s" % toml_str(addr),
            "",
            "[state]",
            "cache_dir = %s" % toml_str(self.data_dir),
            "",
            "[tracing]",
            "use_color = false",
            "",
        ])
        tmp = self.config_file + ".tmp"
        with open(tmp, "w") as f:
            f.write(text)
        os.replace(tmp, self.config_file)

    def check(self):
        """Write the config and have zecnerod check it. Raises SystemExit with the reason."""
        if not os.path.isfile(self.binary) or not os.access(self.binary, os.X_OK):
            raise SystemExit("zecnerod not found at %s (zecnerod.binary in config.json)" % self.binary)
        self.write_config()
        try:
            r = subprocess.run([self.binary, "-c", self.config_file, "check-config"],
                               capture_output=True, text=True, timeout=60)
        except OSError as e:
            raise SystemExit("cannot run %s: %s (is it built for this machine's CPU?)" % (self.binary, e))
        out = ANSI.sub("", (r.stdout + r.stderr)).strip()
        if r.returncode != 0:
            raise SystemExit("zecnerod refused its config: %s" % out.splitlines()[-1] if out else r.returncode)
        log.info("zecnerod: %s", out.splitlines()[-1] if out else "config OK")

    def rpc_port_in_use(self):
        with socket.socket() as sock:
            sock.settimeout(1)
            return sock.connect_ex(("127.0.0.1", self.rpc_port)) == 0

    @staticmethod
    def _child_setup():
        os.setpgrp()     # a Ctrl-C in the terminal reaches this program, which stops zecnerod itself
        try:             # and if this program dies, zecnerod is told to stop too (Linux)
            ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGTERM)   # PR_SET_PDEATHSIG
        except (OSError, AttributeError):
            pass

    async def run(self):
        fast_failures = 0
        while not self.stopping:
            if self.rpc_port_in_use():
                self.status = "port %d already in use" % self.rpc_port
                log.error("something is already listening on 127.0.0.1:%d, the zecnerod RPC port. If it "
                          "is an old zecnerod, stop it (pkill zecnerod); checking again in 30s", self.rpc_port)
                await asyncio.sleep(30)
                continue
            self.status = "starting"
            log.info("starting zecnerod (%s, data in %s, log %s)", self.network, self.data_dir,
                     self.cfg.get("log-file") or "not kept")
            try:
                self.proc = await asyncio.create_subprocess_exec(
                    self.binary, "-c", self.config_file, "start",
                    stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT, preexec_fn=self._child_setup)
            except OSError as e:
                log.error("cannot start zecnerod: %s", e)
                await asyncio.sleep(self.cfg["restart-delay"])
                continue
            self.started_at = time.monotonic()
            self.status = "running"
            await self._pump(self.proc)
            code = await self.proc.wait()
            self.proc = None
            if self.stopping:
                break
            ran = time.monotonic() - self.started_at
            fast_failures = fast_failures + 1 if ran < 120 else 0
            self.restarts += 1
            last = [l for l in self.tail if l.strip()][-3:]
            self.status = "stopped (exit %s)" % code
            log.error("zecnerod stopped (exit code %s) after %ds. Last lines:\n    %s", code, ran,
                      "\n    ".join(last) or "(none)")
            delay = self.cfg["restart-delay"] * min(8, 2 ** fast_failures if fast_failures else 1)
            log.info("restarting zecnerod in %ds", delay)
            await asyncio.sleep(delay)

    async def _pump(self, proc):
        while True:
            line = await proc.stdout.readline()
            if not line:
                return
            text = ANSI.sub("", line.decode("utf-8", "replace")).rstrip()
            self.tail.append(text)
            self.nlog.info(text)
            if " ERROR " in text or text.startswith("ERROR") or "panicked" in text:
                log.warning("zecnerod: %s", text[-300:])

    async def stop(self):
        self.stopping = True
        proc = self.proc
        if proc is None or proc.returncode is not None:
            return
        log.info("stopping zecnerod (up to %ds)...", self.cfg["stop-timeout"])
        try:
            proc.send_signal(signal.SIGINT)
            await asyncio.wait_for(proc.wait(), self.cfg["stop-timeout"])
            log.info("zecnerod stopped")
        except asyncio.TimeoutError:
            log.warning("zecnerod did not stop in time, killing it")
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            pass


# --------------------------------------------------------------------------- #
# server
# --------------------------------------------------------------------------- #
class SoloServer:
    def __init__(self, cfg, node_manager=None):
        self.cfg = cfg
        self.node_manager = node_manager
        self.rpc = NodeRpc(cfg["node"])
        self.sync = {}
        self.template = None
        self.miners = {}
        self.sids = itertools.count(1)
        self.stats = Stats()
        self.verifier = None
        self.node_status = "starting"
        self.template_changed = asyncio.Event()
        self.last_broadcast = 0.0
        self.servers = []
        self.background = set()
        self.submitted = set()       # block hashes already sent to zecnerod
        self.solved = {}             # prev hash -> "pending" or "accepted": one block per height
        self.blocks_file = os.path.expanduser(cfg["blocks-file"]) if cfg.get("blocks-file") else None
        self.worker_diffs = collections.OrderedDict()   # worker name -> its last vardiff difficulty
        if cfg.get("randomx-lib"):
            # the JIT needs executable memory, which some systems forbid: then use the interpreter
            for jit in ((True, False) if cfg.get("randomx-jit") else (False,)):
                try:
                    self.verifier = RandomXVerifier(cfg["randomx-lib"], jit)
                except (OSError, RuntimeError, AttributeError) as e:
                    if jit:
                        log.warning("RandomX JIT not usable (%s), trying the interpreter", e)
                    else:
                        log.error("RandomX verification off: %s", e)
                else:
                    log.info("RandomX verification on (%s, %s, %s shares)", cfg["randomx-lib"],
                             "JIT" if jit else "interpreter", cfg["verify"])
                    break
        # one thread: the verifier hashes one share at a time, and RPC calls keep their own threads
        import concurrent.futures
        self.rx_executor = concurrent.futures.ThreadPoolExecutor(1, thread_name_prefix="randomx")
        self.verify_pending = 0
        self.retry_pause = 3
        self.verify_skipped = 0
        self.verify_warned = 0.0

    MAX_WORKER_DIFFS = 1024

    def remember_diff(self, name, diff):
        self.worker_diffs[name] = diff
        self.worker_diffs.move_to_end(name)
        while len(self.worker_diffs) > self.MAX_WORKER_DIFFS:
            self.worker_diffs.popitem(last=False)

    def spawn(self, coro):
        task = asyncio.ensure_future(coro)
        self.background.add(task)
        task.add_done_callback(self.background.discard)
        return task

    async def call(self, method, params=None, timeout=None):
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: self.rpc.call(method, params, timeout))

    MAX_VERIFY_BACKLOG = 8

    def can_verify(self):
        """RandomX checks are a diagnostic (zecnerod checks every block itself), so when
        shares arrive faster than they can be hashed, skip checks instead of queueing."""
        if self.verify_pending < self.MAX_VERIFY_BACKLOG:
            return True
        self.verify_skipped += 1
        if time.monotonic() - self.verify_warned > 300:
            self.verify_warned = time.monotonic()
            log.warning("shares arrive faster than RandomX can check them: skipping checks while "
                        "%d are queued (raise min-difficulty if this keeps happening)", self.verify_pending)
        return False

    async def verify(self, tpl, blob, rx_hash):
        key = bytes.fromhex(tpl.seed_hash)
        loop = asyncio.get_running_loop()
        self.verify_pending += 1
        try:
            h = await loop.run_in_executor(self.rx_executor, self.verifier.hash,
                                           tpl.algo == "rx/zecnero2", key, blob)
        except RuntimeError as e:
            log.error("RandomX verification failed to run: %s", e)
            return True     # don't punish miners for our own failure; the node checks blocks
        finally:
            self.verify_pending -= 1
        return h == rx_hash

    # ---- templates -------------------------------------------------------- #
    async def fetch_template(self, long_poll_id=None):
        params = [{"longpollid": long_poll_id}] if long_poll_id else []
        timeout = 300 if long_poll_id else None
        return Template(await self.call("getblocktemplate", params, timeout))

    def _explain(self, e):
        msg = e.message if isinstance(e, RpcError) else str(e)
        if (isinstance(e, RpcError) and "RPC cookie" in (msg or "") and self.node_manager
                and self.node_manager.status in ("starting", "running")):
            return "waiting for zecnerod to start"
        if isinstance(e, RpcError) and "miner_address" in (msg or ""):
            return ("zecnerod has no miner_address. Add miner_address = \"<your address>\" under "
                    "[mining] in zecnerod.toml and restart zecnerod")
        return msg

    async def template_loop(self):
        backoff = 1
        while True:
            lpid = self.template.long_poll_id if (self.template and self.cfg["long-poll"]) else None
            try:
                tpl = await self.fetch_template(lpid)
                backoff = 1
            except (RpcError, KeyError, ValueError, TypeError) as e:
                if lpid and isinstance(e, RpcError) and e.code == -2:
                    continue        # a long poll that simply ran out of time: ask again
                status = self._explain(e)
                if status != self.node_status:
                    log.warning("getblocktemplate: %s", status)
                self.node_status = status
                await asyncio.sleep(min(30, backoff))
                backoff *= 2
                continue
            if self.node_status != "ok":
                log.info("zecnerod is giving out work: height %d, %s, network difficulty %.0f",
                         tpl.height, tpl.algo, tpl.network_diff)
                self.node_status = "ok"
            await self.set_template(tpl)
            # a node that answers a long poll at once with nothing new must not make this spin
            if not self.cfg["long-poll"] or tpl.long_poll_id == lpid:
                await asyncio.sleep(self.cfg["poll-interval"])

    async def set_template(self, tpl, force=False):
        old = self.template
        new_block = old is None or old.prev != tpl.prev
        changed = new_block or old.long_poll_id != tpl.long_poll_id or force
        if not changed:
            return
        self.template = tpl
        if new_block:
            log.info("new block template: height %d, network difficulty %.0f, %d tx, %s",
                     tpl.height, tpl.network_diff, len(tpl.txs), tpl.algo)
        await self.broadcast()

    async def broadcast(self):
        self.last_broadcast = time.monotonic()
        tpl = self.template
        await asyncio.gather(*(m.push_job(tpl) for m in list(self.miners.values())),
                             return_exceptions=True)

    async def refresh_loop(self):
        while True:
            await asyncio.sleep(1)
            if self.template and time.monotonic() - self.last_broadcast >= self.cfg["job-refresh"]:
                await self.broadcast()
            # vardiff for miners that stopped sending shares
            for m in list(self.miners.values()):
                if m.login and m.vardiff_tick():
                    await m.push_job(self.template)

    # ---- blocks ----------------------------------------------------------- #
    async def submit_block(self, miner, tpl, pow_input, value):
        block = tpl.block(pow_input)
        block_hash = sha256d(pow_input + b"\x00")[::-1].hex()
        if block_hash in self.submitted or self.solved.get(tpl.prev) in ("pending", "accepted"):
            return       # this height already has a block on its way, or in the chain
        self.submitted.add(block_hash)
        self.solved[tpl.prev] = "pending"
        while len(self.solved) > 64:
            self.solved.pop(next(iter(self.solved)))
        log.warning("*** %s found a block solution at height %d: %s - submitting ***",
                    miner.name, tpl.height, block_hash)
        res = await self._submit_with_retry(tpl, block)
        accepted = res is None
        # another solution for this height may be tried only if this one failed
        self.solved[tpl.prev] = "accepted" if accepted else "failed"
        entry = {"time": int(time.time()), "height": tpl.height, "hash": block_hash,
                 "worker": miner.name, "result": "accepted" if accepted else str(res),
                 "network_difficulty": round(tpl.network_diff), "algo": tpl.algo}
        self.stats.blocks.append(entry)
        if accepted:
            self.stats.worker(miner.name)["blocks"] += 1
            log.warning("*** BLOCK %d ACCEPTED by zecnerod: %s (worker %s) ***", tpl.height, block_hash, miner.name)
        else:
            log.error("block %d was not accepted by zecnerod: %s", tpl.height, res)
        if self.blocks_file:
            try:
                os.makedirs(os.path.dirname(self.blocks_file) or ".", exist_ok=True)
                with open(self.blocks_file, "a") as f:
                    f.write(json.dumps(entry) + "\n")
            except OSError as e:
                log.error("cannot write %s: %s", self.blocks_file, e)
        try:     # move every miner to the next block straight away
            await self.set_template(await self.fetch_template(), force=True)
        except (RpcError, KeyError, ValueError, TypeError) as e:
            log.warning("getblocktemplate after submit: %s", self._explain(e))

    async def _submit_with_retry(self, tpl, block, give_up=600):
        """submitblock; if zecnerod can't be reached (restarting, busy), keep the block and
        try again until it answers, the chain moves past this height, or give_up seconds pass."""
        deadline = time.monotonic() + give_up
        warned = False
        while True:
            try:
                return await self.call("submitblock", [block.hex()], timeout=60)
            except RpcError as e:
                if e.code not in (-1, -2) or time.monotonic() > deadline:
                    return "error: %s" % e
                if self.template is not None and self.template.prev != tpl.prev:
                    return "error: the chain moved on while zecnerod was unreachable (%s)" % e
                if not warned:
                    log.error("zecnerod is unreachable (%s); keeping block %d and retrying", e, tpl.height)
                    warned = True
                await asyncio.sleep(self.retry_pause)

    # ---- connections ------------------------------------------------------ #
    async def on_connect(self, reader, writer):
        if len(self.miners) >= self.cfg["max-connections"]:
            writer.close()
            return
        sid = next(self.sids) & 0xFFFFFFFF
        m = Miner(self, reader, writer, sid)
        self.miners[sid] = m
        try:
            await m.run()
        except Exception:
            log.exception("%s: connection error", m.name)
        finally:
            self.miners.pop(sid, None)
            if m.login is not None:
                log.info("%s disconnected", m.name)

    # ---- http api --------------------------------------------------------- #
    def summary(self):
        st = self.stats
        tpl = self.template
        h10 = Stats.rate(st.share_window, 600, st.started)
        workers = []
        live = collections.Counter(m.name for m in self.miners.values() if m.login)
        for w in st.workers.values():
            workers.append({"name": w["name"], "connections": live.get(w["name"], 0),
                            "accepted": w["accepted"], "rejected": w["rejected"], "invalid": w["invalid"],
                            "blocks": w["blocks"], "last_share": int(w["last_share"]),
                            "hashrate_10m": round(Stats.rate(w["window"], 600, st.started), 2),
                            "hashrate_1h": round(Stats.rate(w["window"], 3600, st.started), 2)})
        net_hashrate = None
        expected = None
        if tpl:
            # Zecnero aims for 75 s blocks; a share of difficulty D takes D hashes on average
            net_hashrate = tpl.network_diff / 75.0
            if h10 > 0:
                expected = round(tpl.network_diff / h10)
        return {
            "version": VERSION, "uptime": int(time.time() - st.started),
            "node": self.node_status, "node_sync": self.sync,
            "zecnerod": ({"managed": True, "status": self.node_manager.status,
                          "restarts": self.node_manager.restarts} if self.node_manager else {"managed": False}),
            "height": tpl.height if tpl else None, "algo": tpl.algo if tpl else None,
            "network_difficulty": round(tpl.network_diff) if tpl else None,
            "network_hashrate_estimate": round(net_hashrate) if net_hashrate else None,
            "hashrate": {"10m": round(h10, 2), "1h": round(Stats.rate(st.share_window, 3600, st.started), 2)},
            "expected_seconds_per_block": expected,
            "miners": sum(1 for m in self.miners.values() if m.login),
            "shares": {"accepted": st.accepted, "rejected": st.rejected, "invalid": st.invalid},
            "blocks": st.blocks[-50:], "workers": workers,
            "verification": ("randomx " + self.cfg["verify"]) if self.verifier else "blake2b consistency only",
            "verification_skipped": self.verify_skipped,
        }

    async def on_http(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split()
            path = parts[1] if len(parts) > 1 else "/"
            headers = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
            token = self.cfg["http"].get("access-token")
            if token and headers.get("authorization") != "Bearer %s" % token:
                code, body = "401 Unauthorized", {"error": "unauthorized"}
            elif parts[0] != "GET":
                code, body = "405 Method Not Allowed", {"error": "read-only API"}
            elif path in ("/", "/stats", "/1/summary"):
                code, body = "200 OK", self.summary()
            elif path in ("/workers", "/1/workers"):
                code, body = "200 OK", self.summary()["workers"]
            elif path == "/blocks":
                code, body = "200 OK", self.stats.blocks
            else:
                code, body = "404 Not Found", {"error": "not found"}
            data = json.dumps(body, indent=2).encode()
            writer.write(("HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                          "Connection: close\r\n\r\n" % (code, len(data))).encode() + data)
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError, IndexError):
            pass
        finally:
            writer.close()

    async def sync_loop(self):
        """Follow zecnerod's sync and peers, for the log and /stats."""
        last_log = 0
        while True:
            try:
                info = await self.call("getblockchaininfo")
                try:
                    peers = len(await self.call("getpeerinfo") or [])
                except RpcError:
                    peers = None
                blocks, est = int(info.get("blocks") or 0), int(info.get("estimatedheight") or 0)
                # a node that gives out templates is synced (estimatedheight means nothing on Regtest)
                synced = est == 0 or blocks >= est - 2 or self.node_status == "ok"
                self.sync = {"blocks": blocks, "estimated_height": est, "peers": peers, "synced": synced,
                             "chain": info.get("chain")}
                if not synced and time.monotonic() - last_log > 60:
                    last_log = time.monotonic()
                    log.info("zecnerod syncing: block %d of ~%d (%.1f%%), %s peers", blocks, est,
                             100.0 * blocks / est if est else 0, "?" if peers is None else peers)
            except RpcError as e:
                self.sync = {"error": e.message}
            await asyncio.sleep(15 if not self.sync.get("synced") else 60)

    async def status_loop(self):
        while True:
            await asyncio.sleep(60)
            s = self.summary()
            if self.template:
                exp = s["expected_seconds_per_block"]
                log.info("height %s | %d miners | %s (10m) | shares %d ok %d stale %d bad | blocks %d%s",
                         s["height"], s["miners"], fmt_hashrate(s["hashrate"]["10m"]),
                         s["shares"]["accepted"], s["shares"]["rejected"], s["shares"]["invalid"],
                         sum(1 for b in self.stats.blocks if b["result"] == "accepted"),
                         " | ~%.1f days per block" % (exp / 86400.0) if exp else "")

    # ---- lifecycle -------------------------------------------------------- #
    async def start(self):
        for b in self.cfg["bind"]:
            srv = await asyncio.start_server(self.on_connect, b["host"], b["port"], limit=16384)
            self.servers.append(srv)
            log.info("stratum listening on %s:%d", b["host"], b["port"])
        if self.cfg["http"].get("enabled"):
            h = self.cfg["http"]
            srv = await asyncio.start_server(self.on_http, h["host"], h["port"])
            self.servers.append(srv)
            log.info("stats API on http://%s:%d/stats", h["host"], h["port"])
        coros = [self.template_loop(), self.refresh_loop(), self.status_loop(), self.sync_loop()]
        if self.node_manager:
            coros.append(self.node_manager.run())
        self.tasks = [asyncio.ensure_future(c) for c in coros]

    async def stop(self):
        if self.node_manager:
            self.node_manager.stopping = True
        for t in getattr(self, "tasks", []):
            t.cancel()
        for s in self.servers:
            s.close()
        for m in list(self.miners.values()):
            m.close()
        if self.node_manager:
            await self.node_manager.stop()

    def bound_ports(self):
        return [s.sockets[0].getsockname()[1] for s in self.servers]


# --------------------------------------------------------------------------- #
def setup_logging(cfg):
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(fmt)
    root.addHandler(h)
    if cfg.get("log-file"):
        path = os.path.expanduser(cfg["log-file"])
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            fh = logging.handlers.RotatingFileHandler(path, maxBytes=5 * 1024 * 1024, backupCount=3)
        except OSError as e:
            log.warning("cannot write the log file %s (%s); logging to the console only", path, e)
        else:
            fh.setFormatter(fmt)
            root.addHandler(fh)


def load_config(path):
    cfg = {}
    if path and os.path.exists(path):
        with open(path) as f:
            cfg = json.load(f)
    elif path:
        raise SystemExit("config file %s not found (copy config.example.json to config.json)" % path)
    return merge(DEFAULTS, cfg)


def main():
    ap = argparse.ArgumentParser(description="Zecnero solo-mining stratum server")
    ap.add_argument("-c", "--config", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
    ap.add_argument("--check", action="store_true", help="fetch one block template, print it and exit")
    args = ap.parse_args()
    cfg = load_config(args.config)
    setup_logging(cfg)
    log.info("zmr-solo-stratum %s", VERSION)
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if cfg.get("randomx-lib"):
        lib = os.path.expanduser(cfg["randomx-lib"])
        cfg["randomx-lib"] = lib if os.path.isabs(lib) else os.path.join(base_dir, lib)
    node_manager = None
    if cfg["zecnerod"].get("manage"):
        node_manager = NodeManager(cfg["zecnerod"], base_dir)
        node_manager.check()
        settings = node_manager.node_settings()
        if settings:
            cfg["node"] = merge(cfg["node"], settings)
        if args.check:
            print("zecnerod config OK; it is started by running this program without --check")
            return
    if args.check:
        srv_rpc = NodeRpc(cfg["node"])
        try:
            info = srv_rpc.call("getblockchaininfo")
            print("node: %s, height %s of %s" % (info.get("chain"), info.get("blocks"), info.get("estimatedheight")))
            tpl = Template(srv_rpc.call("getblocktemplate"))
        except RpcError as e:
            msg = e.message or str(e)
            if "miner_address" in msg:
                msg = "zecnerod has no miner_address: set it under [mining] in zecnerod.toml and restart zecnerod"
            print("FAILED: %s" % msg)
            sys.exit(1)
        print("template OK: height %d, %s, network difficulty %.0f, %d transactions, seed %s"
              % (tpl.height, tpl.algo, tpl.network_diff, len(tpl.txs), tpl.seed_hash))
        print("coinbase pays zecnerod's miner_address; the miner login only names the worker")
        return
    server = SoloServer(cfg, node_manager)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        loop.run_until_complete(server.start())
        loop.run_until_complete(stop.wait())
        log.info("stopping")
    finally:
        loop.run_until_complete(server.stop())


if __name__ == "__main__":
    main()
