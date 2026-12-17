"""Tests of the app around the stratum server.

    python3 -m unittest discover -s tests -v

The end-to-end test mines on a real Regtest zecnerod run by the Zecnero Node app. It needs:
    ZECNEROD=/path/to/zecnerod  RANDOMX_LIB=/path/to/librandomx.so
    NODE_APP=/path/to/umbrel-zecnero/server/server.py
"""
import asyncio
import base64
import http.server
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "server"), HERE]
import server  # noqa: E402
import zmr_solo_stratum as z  # noqa: E402
from test_zmr_solo_stratum import BLOCK_4189, gbt_4189  # noqa: E402

N_MAIN = "N1AMG58pkc6yxPpVow5wP3zRReXna1mENrt"
N_TEST = "nmFd2Dgdzcxo1Bm6zHQhqjUrCvtKBR8Rwni"
U_TEST = ("nuregtest1h3mk538vzc05qkm0t3f0dpf29s2e7ehp60zd693jlc4xz7s35chzq23tmy34nndz2ceqyqaycv0xjltnpx7dfvmsxff8gxl2y"
          "8h4g4zqhn9xgz8ev4vmwd9fd7qx07g62a03tpln6wwwn6gdxe8s8cjwgm4ze6v5gnaamqwss356egh3hd0gcgxjk2dz5su6t6q6rw2y6sv"
          "4gdqwrw8")
E2E = all(os.environ.get(k) for k in ("ZECNEROD", "RANDOMX_LIB", "NODE_APP"))


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


class FakeNodeApp:
    def __init__(self, running=None):
        self.running, self.asked = running, []

    def request(self, address=None):
        if address:
            self.asked.append(address)
            if address == "bad":
                raise ValueError("That is not a valid Zecnero address.")
            self.running = address
        return {"runningAddress": self.running}


class PayoutTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def datum(self, node_app, address=None):
        path = os.path.join(self.dir.name, "settings.json")
        if address:
            with open(path, "w") as f:
                json.dump({"payoutAddress": address}, f)
        cfg = z.merge(z.DEFAULTS, {"blocks-file": os.path.join(self.dir.name, "blocks.jsonl")})
        d = server.DatumServer(cfg, node_app, path)

        async def call(method, params=None, timeout=None):
            return gbt_4189()
        d.call = call
        return d

    def test_scripts(self):
        self.assertEqual(server.output_script(N_MAIN), server.output_script(N_TEST))
        self.assertTrue(server.output_script("N1AMG58pkc6yxPpVow5wP3zRReXna1mENrt").startswith(b"\x76\xa9\x14"))
        with self.assertRaises(ValueError):
            server.output_script(N_MAIN[:-1] + "u")

    def test_reads_the_reward_of_a_real_block(self):
        script = bytes.fromhex("76a914d0dadbdb6e1dc67fa525c63cf437f882663c2cf488ac")
        self.assertEqual(server.paid_to(BLOCK_4189[142:], script), 606250000)
        self.assertIsNone(server.paid_to(BLOCK_4189[142:], server.output_script(N_MAIN)))

    def test_refuses_a_template_that_pays_someone_else(self):
        d = self.datum(FakeNodeApp(N_MAIN), N_MAIN)     # block 4189 pays another address
        with self.assertRaisesRegex(server.PayoutMismatch, "does not pay your address"):
            asyncio.run(d.fetch_template())
        self.assertIsNone(d.template)

    def test_puts_the_address_back_on_the_node(self):
        node_app = FakeNodeApp(N_TEST)
        with self.assertRaisesRegex(server.PayoutMismatch, "restart"):
            asyncio.run(self.datum(node_app, N_MAIN).fetch_template())
        self.assertEqual(node_app.asked, [N_MAIN])

    def test_no_address_no_work(self):
        with self.assertRaises(server.PayoutMismatch):
            asyncio.run(self.datum(FakeNodeApp()).fetch_template())

    def test_a_template_from_before_a_change_is_dropped(self):
        d = self.datum(FakeNodeApp("nu1old"), "nu1old")

        async def call(*_):
            d.generation += 1
            return gbt_4189()
        d.call = call
        with self.assertRaisesRegex(server.PayoutMismatch, "changed"):
            asyncio.run(d.fetch_template())

    def test_refused_address_is_not_saved(self):
        d = self.datum(FakeNodeApp(N_MAIN), N_MAIN)
        with self.assertRaises(ValueError):
            asyncio.run(d.set_payout("bad"))
        self.assertEqual((d.address, d._load_address()), (N_MAIN, N_MAIN))

    def test_block_survives_a_node_restart(self):
        """The gateway's "restarting" answer must count as unreachable, so a found block is retried."""
        answers = [(503, {"error": {"code": -28, "message": "restarting"}})] * 2 + [(200, {"result": None})]

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                code, body = answers.pop(0)
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        cfg = z.merge(z.DEFAULTS, {"node": {"rpc-url": "http://127.0.0.1:%d/" % srv.server_port, "cookie-path": None}})
        d = server.DatumServer(cfg, FakeNodeApp(), os.path.join(self.dir.name, "s.json"))
        d.retry_pause = 0.01
        self.assertIsNone(asyncio.run(d._submit_with_retry(z.Template(gbt_4189()), b"\x00")))
        self.assertEqual(answers, [])

    def test_a_height_can_be_solved_again_after_a_reorg(self):
        d = self.datum(FakeNodeApp())
        first, second = z.Template(gbt_4189()), z.Template(gbt_4189(previousblockhash="11" * 32))

        async def run():
            await d.set_template(first)
            d.solved[first.prev] = "accepted"
            await d.set_template(first, force=True)         # the same tip: still solved
            self.assertIn(first.prev, d.solved)
            await d.set_template(second)
            await d.set_template(first)
            self.assertNotIn(first.prev, d.solved)
        asyncio.run(run())

    def test_blocks_are_remembered(self):
        with open(os.path.join(self.dir.name, "blocks.jsonl"), "w") as f:
            f.write('{"height": 5, "hash": "aa", "result": "accepted"}\n{"height": 6, "ha')
        d = self.datum(FakeNodeApp())
        self.assertEqual([b["height"] for b in d.blocks()], [5])


def hash_job(verifier, job, start):
    """Mine one job the way xmrig does, until a hash meets the job's target."""
    blob, seed = bytearray.fromhex(job["blob"]), bytes.fromhex(job["seed_hash"])
    target = struct.unpack("<Q", bytes.fromhex(job["target"]))[0]
    for nonce in range(start, start + 100000):
        blob[108:112] = struct.pack("<I", nonce)
        v2 = job["algo"] == "rx/zecnero2"
        rx = verifier.hash(v2, seed, bytes(blob))
        result = z.hashlib.blake2b(bytes(blob) + rx, digest_size=32).digest() if v2 else rx
        if struct.unpack("<Q", result[24:])[0] < target:
            share = {"job_id": job["job_id"], "nonce": struct.pack("<I", nonce).hex(), "result": result.hex()}
            return dict(share, commitment=rx.hex()) if v2 else share
    raise AssertionError("no share found")


@unittest.skipUnless(E2E, "needs ZECNEROD, RANDOMX_LIB and NODE_APP")
class EndToEndTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        nweb, nrpc, np2p, ninner, self.web, self.stratum = free_ports(6)
        self.nrpc = nrpc
        common = dict(os.environ, BIND="127.0.0.1", PYTHONDONTWRITEBYTECODE="1")
        self.start("node", os.environ["NODE_APP"], dict(
            common, NETWORK="Regtest", DATA_DIR=self.dir.name + "/node", WEB_PORT=str(nweb), RPC_PORT=str(nrpc),
            P2P_PORT=str(np2p), NODE_RPC_PORT=str(ninner), RPC_USER="umbrel", RPC_PASS="secret"))
        self.start("datum", os.path.join(HERE, "..", "server", "server.py"), dict(
            common, DATA_DIR=self.dir.name + "/datum", WEB_PORT=str(self.web), STRATUM_PORT=str(self.stratum),
            NODE_HOST="127.0.0.1", NODE_RPC_PORT=str(nrpc), NODE_API_URL="http://127.0.0.1:%d" % nweb,
            NODE_RPC_USER="umbrel", NODE_RPC_PASS="secret"))
        self.verifier = z.RandomXVerifier(os.environ["RANDOMX_LIB"], jit=True)

    def start(self, name, path, environ):
        out = open(os.path.join(self.dir.name, name + ".log"), "w")
        proc = subprocess.Popen([sys.executable, path], env=environ, stdout=out, stderr=subprocess.STDOUT)

        def stop():
            proc.terminate()
            code = proc.wait(30)
            out.close()
            if code:
                with open(out.name) as f:
                    self.fail("%s exited with %s:\n%s" % (name, code, f.read()[-3000:]))
        self.addCleanup(stop)

    def http(self, path, body=None, content_type="application/json"):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.web, path),
                                     json.dumps(body).encode() if body else None, {"Content-Type": content_type})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def rpc(self, method, *params):
        req = urllib.request.Request("http://127.0.0.1:%d/" % self.nrpc,
                                     json.dumps({"id": 1, "method": method, "params": params}).encode(),
                                     {"Authorization": "Basic " + base64.b64encode(b"umbrel:secret").decode()})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())["result"]

    def wait_for(self, check, what, timeout=90):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                value = check()
            except OSError:
                value = None
            if value:
                return value
            time.sleep(0.1)
        raise AssertionError("timed out waiting for %s: %s" % (what, self.http("/api/status")[1]))

    def ready(self):
        return self.wait_for(lambda: self.http("/api/status")[1]["state"] == "ready", "work")

    def mine(self, blocks):
        """Log in, mine this many blocks, and return once zecnerod has them."""
        goal = self.rpc("getblockcount") + blocks
        with socket.create_connection(("127.0.0.1", self.stratum), timeout=60) as s:
            f = s.makefile("rw")

            def send(method, params):
                f.write(json.dumps({"id": 1, "method": method, "params": params}) + "\n")
                f.flush()
            send("login", {"login": "x", "pass": "x", "rigid": "rig1", "agent": "test", "algo": ["rx/zecnero2", "rx/zecnero"]})
            job = json.loads(f.readline())["result"]["job"]
            nonce = 0
            while True:
                send("submit", hash_job(self.verifier, job, nonce))
                height = job["height"]
                while job["height"] == height:
                    msg = json.loads(f.readline())
                    if msg.get("method") == "job":
                        job = msg["params"]
                    else:
                        self.assertIsNone(msg["error"])
                if height >= goal:
                    break
        self.wait_for(lambda: self.rpc("getblockcount") == goal, "block %d" % goal, 10)

    def coinbase(self, height):
        return bytes.fromhex(self.rpc("getblock", str(height), 0))[142:]

    def test_mining(self):
        self.wait_for(lambda: self.http("/api/status")[1]["state"] == "setup", "the dashboard")
        self.assertEqual(self.http("/api/payout", {"address": N_TEST}, "text/plain")[0], 415)
        self.wait_for(lambda: self.http("/api/payout", {"address": N_MAIN})[0] == 400, "a refusal")
        self.assertEqual(self.http("/api/payout", {"address": N_TEST})[0], 200)
        self.ready()
        self.mine(3)
        top = self.rpc("getblockcount")
        paid = server.paid_to(self.coinbase(top), server.output_script(N_TEST))
        self.assertGreater(paid, 0)

        # change the payout to a shielded address: the next blocks must not pay the old one
        self.assertEqual(self.http("/api/payout", {"address": U_TEST})[0], 200)
        self.ready()
        self.assertEqual(self.rpc("getblockcount"), 3)      # the restart kept the blocks just found
        self.mine(2)
        top = self.rpc("getblockcount")
        self.assertIsNone(server.paid_to(self.coinbase(top), server.output_script(N_TEST)))

        s = self.http("/api/status")[1]
        self.assertEqual((s["blocksFound"], s["shares"]["invalid"], s["payout"]["address"]), (5, 0, U_TEST))
        self.assertEqual(s["workers"][0]["name"], "rig1")
        self.wait_for(lambda: all((b["confirmations"] or 0) > 0 for b in self.http("/api/status")[1]["blocks"]),
                      "confirmations")
        self.assertEqual(self.http("/api/widget/stats")[1]["items"][2]["text"], "5")
        print("reward per block on Regtest:", paid / 1e8, "ZMR")


if __name__ == "__main__":
    unittest.main()
