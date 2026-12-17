#!/usr/bin/env python3
"""
Zecnero Datum for umbrelOS: a solo-mining stratum server on the Zecnero Node app's templates.

The stratum server is zmr_solo_stratum.py, unchanged. This file adds what the app needs:
  * the payout address. zecnerod builds the coinbase, so it decides who is paid: the address is
    handed to the Zecnero Node app, which restarts zecnerod with it.
  * a check of every template before miners get work from it (DatumServer.fetch_template).
  * the dashboard, behind Umbrel's login.
"""

import asyncio
import base64
import collections
import hashlib
import json
import logging
import mimetypes
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import zmr_solo_stratum as stratum

log = logging.getLogger("zecnero-datum")
PUBLIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")

# Base58Check prefixes of P2SH addresses, on Mainnet and on the test networks
P2SH_PREFIXES = (b"\x0b\xd8", b"\x19\x59")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def env(name, default=""):
    return os.environ.get(name) or default


def is_transparent(address):
    """N1… on Mainnet, nm… on test networks. nu… addresses are paid inside a shielded output."""
    return not address.startswith("nu")


def output_script(address):
    """The script that pays a transparent address. Raises ValueError."""
    number = 0
    for c in address:
        number = number * 58 + B58.index(c)
    raw = number.to_bytes(26, "big")
    if hashlib.sha256(hashlib.sha256(raw[:22]).digest()).digest()[:4] != raw[22:]:
        raise ValueError("bad address checksum")
    if raw[:2] in P2SH_PREFIXES:
        return b"\xa9\x14" + raw[2:22] + b"\x87"
    return b"\x76\xa9\x14" + raw[2:22] + b"\x88\xac"


def paid_to(coinbase, script):
    """The amount (in the smallest unit) a coinbase transaction's output pays to script, or None."""
    at = coinbase.find(bytes([len(script)]) + script)
    return int.from_bytes(coinbase[at - 8:at], "little") if at >= 8 else None


# zecnerod writes its newest blocks to disk at most every 5 seconds, and forgets the ones it has
# not written when it restarts.
BLOCK_SAVE_SECONDS = 10


class PayoutMismatch(ValueError):
    pass


class NodeApp:
    """The Zecnero Node app's /api/mining."""

    def __init__(self, url, user, password):
        self.url = url.rstrip("/") + "/api/mining"
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def request(self, address=None):
        body = json.dumps({"address": address}).encode() if address else None
        req = urllib.request.Request(self.url, body, {"Authorization": self.auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=75) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            try:
                message = json.loads(e.read())["error"]
            except (ValueError, KeyError, TypeError):
                message = "HTTP %d" % e.code
            if e.code == 400:
                raise ValueError(message)
            raise ConnectionError("Zecnero Node: %s" % message)
        except (OSError, ValueError) as e:
            raise ConnectionError("Can't reach the Zecnero Node app: %s" % getattr(e, "reason", e))


class DatumServer(stratum.SoloServer):
    """The stratum server, giving out work only when it pays the saved address."""

    def __init__(self, cfg, node_app, settings_file):
        super().__init__(cfg)
        self.node_app = node_app
        self.settings_file = settings_file
        self.address = self._load_address()
        self.payout_error = None
        self.reward = None
        self.generation = 0             # goes up with every payout change
        self.last_accepted = float("-inf")
        self.change_lock = asyncio.Lock()
        self.confirmations = {}         # block hash -> confirmations, -1 when orphaned
        self.history = self._load_blocks()

    # ---- files ------------------------------------------------------------- #
    def _load_address(self):
        try:
            with open(self.settings_file) as f:
                return json.load(f).get("payoutAddress") or None
        except FileNotFoundError:
            return None
        except (OSError, ValueError, AttributeError) as e:
            log.error("cannot read %s: %s", self.settings_file, e)
            return None

    def _save_address(self):
        tmp = self.settings_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"payoutAddress": self.address}, f)
        os.replace(tmp, self.settings_file)

    def _load_blocks(self):
        blocks = []
        try:
            with open(self.blocks_file) as f:
                for line in f:
                    try:
                        blocks.append(json.loads(line))
                    except ValueError:
                        pass            # a line cut short by a power cut
        except OSError:
            pass
        return blocks

    async def call(self, method, params=None, timeout=None):
        try:
            return await super().call(method, params, timeout)
        except stratum.RpcError as e:
            if e.code == -28:
                # Zecnero Node's answer while zecnerod restarts. The stratum server knows -1 as
                # "unreachable", and keeps a found block and retries it on that code only.
                raise stratum.RpcError(-1, e.message)
            raise

    # ---- payout ------------------------------------------------------------ #
    async def node_mining(self, address=None):
        return await asyncio.get_running_loop().run_in_executor(None, self.node_app.request, address)

    def drop_work(self):
        """Forget the current work. Miners are disconnected, as xmrig would keep hashing the old
        job; they reconnect by themselves and get work once there is a checked template."""
        self.generation += 1
        self.template = None
        self.reward = None
        for miner in list(self.miners.values()):
            miner.close()

    async def set_payout(self, address):
        async with self.change_lock:
            if address != self.address:
                while (wait := self.last_accepted + BLOCK_SAVE_SECONDS - time.monotonic()) > 0:
                    await asyncio.sleep(wait)       # don't restart zecnerod on a block just found
                await self.node_mining(address)     # ValueError when zecnerod refuses it
                self.address = address
                self._save_address()
                self.payout_error = None
                log.info("block rewards go to %s", address)
                self.drop_work()

    async def fetch_template(self, long_poll_id=None):
        if not self.address:
            raise PayoutMismatch("Enter a payout address to start mining.")
        generation, address = self.generation, self.address
        tpl = await super().fetch_template(long_poll_id)
        try:
            await self.check_payout(tpl, address)
        except PayoutMismatch as e:
            if self.template is not None:
                self.drop_work()
            self.payout_error = str(e)
            raise
        if generation != self.generation:
            raise PayoutMismatch("The payout address changed.")
        self.payout_error = None
        return tpl

    async def check_payout(self, tpl, address):
        try:
            running = (await self.node_mining()).get("runningAddress")
        except ConnectionError as e:
            raise PayoutMismatch(str(e))
        if running != address:
            # for example after Zecnero Node was reinstalled
            log.warning("Zecnero Node pays %s instead of %s; setting it again", running, address)
            try:
                await self.node_mining(address)
            except (ConnectionError, ValueError) as e:
                raise PayoutMismatch(str(e))
            raise PayoutMismatch("Waiting for Zecnero Node to restart with your payout address.")
        if is_transparent(address):
            self.reward = paid_to(tpl.coinbase, output_script(address))
            if not self.reward:
                raise PayoutMismatch("Zecnero Node's block template does not pay your address.")

    async def template_loop(self):
        while True:         # no point in asking for work before there is an address
            while not self.address:
                self.node_status = "Enter a payout address to start mining."
                await asyncio.sleep(0.5)
            await super().template_loop()

    async def set_template(self, tpl, force=False):
        if (self.template is None or self.template.prev != tpl.prev) and self.solved.get(tpl.prev) == "accepted":
            # The chain went back to a height solved before: the block was reorganized away or lost
            # in a restart. Without this, new solutions for the height would be thrown away.
            log.warning("block %d is open again: the one found before is no longer in the chain", tpl.height)
            del self.solved[tpl.prev]
        await super().set_template(tpl, force)

    # ---- blocks found ------------------------------------------------------ #
    async def _submit_with_retry(self, tpl, block, give_up=600):
        result = await super()._submit_with_retry(tpl, block, give_up)
        if result is None:
            self.last_accepted = time.monotonic()
        return result

    def blocks(self):
        return self.history + self.stats.blocks

    async def confirm_loop(self):
        """Whether the blocks found are still in the chain."""
        while True:
            for block in self.blocks()[-50:]:
                if block.get("result") != "accepted" or self.confirmations.get(block["hash"], 0) >= 100:
                    continue
                try:
                    header = await self.call("getblockheader", [block["hash"]])
                    self.confirmations[block["hash"]] = int(header.get("confirmations") or 0)
                except stratum.RpcError as e:
                    if e.code in (-5, -8):      # zecnerod does not know the block (any more)
                        self.confirmations[block["hash"]] = -1
                    elif e.code in (-1, -2, -28):
                        break
            await asyncio.sleep(20)

    async def start(self):
        await super().start()
        self.tasks.append(asyncio.ensure_future(self.confirm_loop()))

    # ---- dashboard --------------------------------------------------------- #
    def status(self):
        s = self.summary()
        agents = collections.defaultdict(list)
        for m in self.miners.values():
            if m.login is not None:
                agents[m.name].append(m)
        for w in s["workers"]:
            live = agents.get(w["name"]) or []
            w["address"] = live[0].ip if live else None
            w["agent"] = live[0].agent if live else None
            w["difficulty"] = int(live[0].diff) if live else None
        blocks = self.blocks()
        sync = self.sync
        if not self.address:
            state, message = "setup", "Enter a payout address to start mining."
        elif self.template is not None and self.node_status == "ok":
            state, message = "ready", "Giving out work for block %d." % s["height"]
        elif sync.get("synced") is False:
            state, message = "syncing", "Zecnero Node is still syncing. Mining starts when it has caught up."
        else:
            state = "waiting"
            message = self.payout_error or sync.get("error") or (
                "Waiting for Zecnero Node." if self.node_status in ("ok", "starting") else self.node_status)
        return {
            "state": state, "message": message, "version": stratum.VERSION, "uptime": s["uptime"],
            "height": s["height"], "algo": s["algo"], "networkDifficulty": s["network_difficulty"],
            "networkHashrate": s["network_hashrate_estimate"], "hashrate": s["hashrate"],
            "secondsPerBlock": s["expected_seconds_per_block"], "shares": s["shares"], "miners": s["miners"],
            "workers": sorted(s["workers"], key=lambda w: (not w["connections"], w["name"])),
            "blocksFound": sum(b.get("result") == "accepted" for b in blocks),
            "blocks": [dict(b, confirmations=self.confirmations.get(b.get("hash"))) for b in blocks[-50:]][::-1],
            "sync": sync,
            "payout": {"address": self.address, "reward": self.reward, "error": self.payout_error,
                       "checked": state == "ready",
                       "transparent": is_transparent(self.address) if self.address else None},
        }

    def widget(self):
        s = self.summary()
        rate, unit = si(s["hashrate"]["10m"])
        seconds = s["expected_seconds_per_block"]
        when, when_unit = duration(seconds) if seconds else ("-", "no miners")
        found = sum(b.get("result") == "accepted" for b in self.blocks())
        return {"type": "four-stats", "refresh": "5s", "link": "", "items": [
            {"title": "Hashrate", "text": rate, "subtext": unit},
            {"title": "Miners", "text": str(s["miners"]), "subtext": "online"},
            {"title": "Blocks found", "text": str(found), "subtext": "blocks"},
            {"title": "Time to block", "text": when, "subtext": when_unit}]}


def si(value, unit="H/s"):
    value = float(value or 0)
    for prefix in ("", "K", "M", "G", "T"):
        if value < 1000 or prefix == "T":
            break
        value /= 1000
    return ("%d" % value if prefix == "" or value >= 100 else "%.1f" % value), prefix + unit


def duration(seconds):
    for size, name in ((365 * 86400, "years"), (86400, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= size:
            return "%.1f" % (seconds / size), name
    return "%d" % seconds, "seconds"


class LogLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = collections.deque(maxlen=200)
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S"))

    def emit(self, record):
        self.lines.append(self.format(record))


# --------------------------------------------------------------------------- #
# dashboard
# --------------------------------------------------------------------------- #
class WebHandler(BaseHTTPRequestHandler):
    """The dashboard. Umbrel's app proxy asks for the Umbrel login before it gets here."""
    protocol_version = "HTTP/1.1"
    timeout = 30
    server_version, sys_version = "zecnero-datum", ""

    def log_message(self, *args):
        pass

    def send(self, code, body, content_type="application/json", headers=()):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def in_loop(self, make):
        """Run make() in the stratum server's event loop, which owns all its state."""
        async def run():
            result = make()
            return await result if asyncio.iscoroutine(result) else result
        return asyncio.run_coroutine_threadsafe(run(), self.server.loop).result(90)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        datum = self.server.datum
        if path == "/api/status":
            return self.send(200, dict(self.in_loop(datum.status), stratum={
                "host": self.server.device, "port": self.server.stratum_port}))
        if path == "/api/widget/stats":
            return self.send(200, self.in_loop(datum.widget))
        if path == "/api/log":
            return self.send(200, {"lines": list(self.server.lines)})
        self.static(path)

    do_HEAD = do_GET

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= 4096:
            self.close_connection = True
            return self.send(400, {"error": "bad request size"})
        raw = self.rfile.read(length)
        if self.path != "/api/payout":
            return self.send(404, {"error": "not found"})
        # another website can't send this content type without the browser asking first (CORS)
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self.send(415, {"error": "send JSON"})
        try:
            address = json.loads(raw)["address"].strip()
        except (ValueError, KeyError, TypeError, AttributeError):
            address = ""
        if not address:
            return self.send(400, {"error": "Enter a Zecnero address."})
        try:
            self.in_loop(lambda: self.server.datum.set_payout(address))
        except ValueError as e:
            return self.send(400, {"error": str(e)})
        except ConnectionError as e:
            return self.send(503, {"error": str(e)})
        self.send(200, {"address": address})

    def static(self, path):
        name = "index.html" if path == "/" else path.lstrip("/")
        full = os.path.realpath(os.path.join(PUBLIC, name))
        if not full.startswith(PUBLIC + os.sep) or not os.path.isfile(full):
            return self.send(404, {"error": "not found"})
        with open(full, "rb") as f:
            data = f.read()
        kind = "font/woff2" if full.endswith(".woff2") else mimetypes.guess_type(full)[0] or "application/octet-stream"
        cache = "max-age=86400" if "/fonts/" in full else "no-cache"
        self.send(200, data, kind, [("Cache-Control", cache), ("Content-Security-Policy", "default-src 'self'")])


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            log.exception("request from %s", client_address[0])


def build():
    data = env("DATA_DIR", "/data")
    os.makedirs(data, exist_ok=True)
    host, user, password = env("NODE_HOST", "dwarner-zecnero_app_1"), env("NODE_RPC_USER", "umbrel"), env("NODE_RPC_PASS")
    cfg = stratum.merge(stratum.DEFAULTS, {
        "bind": [{"host": env("BIND", "0.0.0.0"), "port": int(env("STRATUM_PORT", "3339"))}],
        "node": {"rpc-url": "http://%s:%s/" % (host, env("NODE_RPC_PORT", "8732")), "cookie-path": None,
                 "rpc-user": user, "rpc-password": password,
                 "timeout": 60},        # a shielded coinbase takes a small computer seconds to prove
        "randomx-lib": env("RANDOMX_LIB") or None,
        "http": {"enabled": False},
        "blocks-file": os.path.join(data, "blocks.jsonl"), "log-file": None,
    })
    node_app = NodeApp(env("NODE_API_URL", "http://%s:3000" % host), user, password)
    return DatumServer(cfg, node_app, os.path.join(data, "settings.json"))


async def serve(stop):
    lines = LogLines()
    logging.getLogger().addHandler(lines)
    datum = build()
    await datum.start()
    web = WebServer((env("BIND", "0.0.0.0"), int(env("WEB_PORT", "3000"))), WebHandler)
    web.datum, web.loop, web.lines = datum, asyncio.get_running_loop(), lines.lines
    web.device, web.stratum_port = env("DEVICE_DOMAIN_NAME", "umbrel.local"), datum.cfg["bind"][0]["port"]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    log.info("dashboard on port %d", web.server_address[1])
    try:
        await stop.wait()
    finally:
        log.info("stopping")
        await asyncio.get_running_loop().run_in_executor(None, web.shutdown)
        web.server_close()
        await datum.stop()
        logging.getLogger().removeHandler(lines)


async def run():
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    await serve(stop)
    # A long poll may be waiting in a worker thread for the next block, for minutes. Python would
    # wait for it before exiting; everything worth saving is on disk already.
    logging.shutdown()
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(levelname)-7s %(message)s")
    asyncio.run(run())
