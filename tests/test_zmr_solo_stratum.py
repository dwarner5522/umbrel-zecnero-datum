"""Tests for zmr_solo_stratum against a mock zecnerod and mock miners.

    python3 -m unittest discover -s tests -v

Set ZMR_RANDOMX_LIB=/path/to/librandomx.so (the Zecnero fork) to also run the
RandomX verification tests.
"""
import asyncio
import hashlib
import http.server
import json
import os
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
import zmr_solo_stratum as z  # noqa: E402

# Zecnero mainnet block 4189, as zecnerod returned it (getblock 4189 0 / 1).
BLOCK_4189 = bytes.fromhex(
    "04000000ba7d821254d74d3e557e67475d57385d7f020b6a67c6e7b99e44c35fe84b31be303550b92d4548"
    "68fb5bd2b9279bb455b73b417a859efb4e79344fa0609d3f952694b39592e64f2551ebf52c73fb1ab9232b"
    "cf442fa4bf71b4f791dfa404b83c3c93216b2412011d217f0d00657c485e00000000000023d40000000000"
    "00000000000000000000000001050000800a27a7265a4d5203000000005d1000000100000000000000000000"
    "00000000000000000000000000000000000000000000ffffffff08025d1004f09fa693ffffffff0210a42224"
    "000000001976a914d0dadbdb6e1dc67fa525c63cf437f882663c2cf488ac301a1e010000000017a914ff5710"
    "543cb0198faa2c3062874039721fb4e64887000000")
HASH_4189 = "2233d9323036cf9fc07e211f4306f494a74f27c8896e33a0d6934a6ea32a31ea"
SEED_4189 = "7c52e077237fd823a48dda8388c206f6e65966c6e97402d373ccb50ad2ba6ed1"  # hash of block 4096
POW_4189 = "8439fcd2020b038c5abfd936683713c92f41f79b73bdc59377821b3000000000"
PREV_4189 = "be314be85fc3449eb9e7c6676a0b027f5d38575d47677e553e4dd75412827dba"


def gbt_4189(**over):
    """A template with the fields of block 4189, so the header can be rebuilt."""
    g = {
        "version": 4, "height": 4189, "previousblockhash": PREV_4189,
        "defaultroots": {
            "merkleroot": "953f9d60a04f34794efb9e857a413bb755b49b27b9d25bfb6848452db9503530",
            "blockcommitmentshash": "3cb804a4df91f7b471bfa42f44cf2b23b91afb732cf5eb51254fe69295b39426"},
        "bits": "1d011224", "target": "%064x" % z.bits_to_target(0x1d011224),
        "curtime": 1797362492, "mintime": 1797362000, "maxtime": 1797363392,
        "seedhash": bytes.fromhex(SEED_4189)[::-1].hex(), "algo": "rx/zecnero2",
        "longpollid": "lp-1", "coinbasetxn": {"data": BLOCK_4189[142:].hex()}, "transactions": [],
    }
    g.update(over)
    return g


class MockNode:
    """A zecnerod stand-in: getblocktemplate and submitblock over HTTP JSON-RPC."""

    def __init__(self, gbt):
        self.gbt = gbt
        self.submitted = []
        self.lock = threading.Lock()
        self.error = None
        self.fail_submits = 0      # answer this many submitblock calls with HTTP 503
        node = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["content-length"])))
                with node.lock:
                    if req["method"] == "getblocktemplate":
                        if node.error:
                            out = {"id": req["id"], "error": node.error, "result": None}
                        else:
                            out = {"id": req["id"], "error": None, "result": node.gbt}
                    elif req["method"] == "submitblock" and node.fail_submits > 0:
                        node.fail_submits -= 1
                        self.send_response(503)
                        self.send_header("content-length", "0")
                        self.end_headers()
                        return
                    elif req["method"] == "submitblock":
                        node.submitted.append(req["params"][0])
                        out = {"id": req["id"], "error": None, "result": None}
                    else:
                        out = {"id": req["id"], "error": {"code": -32601, "message": "no"}, "result": None}
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def set(self, gbt):
        with self.lock:
            self.gbt = gbt

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()   # refuse new connections at once, so no request waits out a timeout


class MockMiner:
    def __init__(self, port):
        self.port = port
        self.ids = 0
        self.jobs = []

    async def connect(self):
        self.r, self.w = await asyncio.open_connection("127.0.0.1", self.port)

    async def request(self, method, params):
        self.ids += 1
        rid = self.ids
        self.w.write((json.dumps({"id": rid, "jsonrpc": "2.0", "method": method, "params": params}) + "\n").encode())
        await self.w.drain()
        while True:
            msg = json.loads(await asyncio.wait_for(self.r.readline(), 5))
            if msg.get("method") == "job":
                self.jobs.append(msg["params"])
                continue
            if msg.get("id") == rid:
                return msg

    async def next_job(self, timeout=5):
        while True:
            msg = json.loads(await asyncio.wait_for(self.r.readline(), timeout))
            if msg.get("method") == "job":
                self.jobs.append(msg["params"])
                return msg["params"]

    @staticmethod
    def share(job, nonce, rx_hash=b"\x11" * 32):
        blob = bytes.fromhex(job["blob"])
        blob = blob[:108] + struct.pack("<I", nonce) + blob[112:]
        result = hashlib.blake2b(blob + rx_hash, digest_size=32).digest()
        return {"id": "x", "job_id": job["job_id"], "nonce": struct.pack("<I", nonce).hex(),
                "result": result.hex(), "commitment": rx_hash.hex(), "algo": job["algo"]}

    def close(self):
        self.w.close()


class HeaderTests(unittest.TestCase):
    def test_rebuilds_mainnet_block_4189(self):
        tpl = z.Template(gbt_4189())
        extranonce = BLOCK_4189[112:140]
        blob = tpl.blob(1797362492, extranonce)
        pow_input = blob[:108] + BLOCK_4189[108:112] + blob[112:]
        self.assertEqual(pow_input, BLOCK_4189[:140])
        self.assertEqual(tpl.block(pow_input), BLOCK_4189)
        self.assertEqual(z.sha256d(BLOCK_4189[:141])[::-1].hex(), HASH_4189)

    def test_pow_value_v2(self):
        blob = BLOCK_4189[:140]
        h = b"\x22" * 32
        res = hashlib.blake2b(blob + h, digest_size=32).digest()
        self.assertEqual(z.pow_value("rx/zecnero2", blob, res, h), (res, h))
        with self.assertRaises(ValueError):
            z.pow_value("rx/zecnero2", blob, b"\x00" * 32, h)
        with self.assertRaises(ValueError):
            z.pow_value("rx/zecnero2", blob, res, None)

    def test_targets(self):
        self.assertEqual(z.target64_hex(z.diff_to_target64(1)), "ffffffffffffffff")
        self.assertAlmostEqual(z.DIFF1 / z.diff_to_target64(5000), 5000, delta=1)
        self.assertEqual(z.bits_to_target(0x1d011224) >> 192, 0x0112240000)
        self.assertEqual(z.compact_size(1), b"\x01")
        self.assertEqual(z.compact_size(300), b"\xfd\x2c\x01")


@unittest.skipUnless(os.environ.get("ZMR_RANDOMX_LIB"), "set ZMR_RANDOMX_LIB to test RandomX verification")
class RandomXTests(unittest.TestCase):
    def test_mainnet_block_4189_pow(self):
        for jit in (False, True):
            with self.subTest(jit=jit):
                self.check_block_4189(jit)

    def check_block_4189(self, jit):
        v = z.RandomXVerifier(os.environ["ZMR_RANDOMX_LIB"], jit)
        tpl = z.Template(gbt_4189())
        h = v.hash(True, bytes.fromhex(tpl.seed_hash), BLOCK_4189[:140])
        value, _ = z.pow_value("rx/zecnero2", BLOCK_4189[:140],
                               hashlib.blake2b(BLOCK_4189[:140] + h, digest_size=32).digest(), h)
        self.assertEqual(value.hex(), POW_4189)
        self.assertLessEqual(int.from_bytes(value, "little"), tpl.target)


class ServerTests(unittest.IsolatedAsyncioTestCase):
    EASY = "%064x" % ((1 << 256) - 1)       # every share is a block
    HARD = "%064x" % 1                      # no share is a block

    async def asyncSetUp(self):
        self.node = MockNode(gbt_4189(target=self.HARD))
        self.server = self.make_server()
        await self.server.start()
        for _ in range(100):
            if self.server.template:
                break
            await asyncio.sleep(0.02)
        self.port = self.server.bound_ports()[0]

    def make_server(self, **over):
        cfg = z.merge(z.DEFAULTS, {
            "bind": [{"host": "127.0.0.1", "port": 0}],
            "node": {"rpc-url": "http://127.0.0.1:%d/" % self.node.port, "cookie-path": None},
            "long-poll": False, "poll-interval": 0.05, "http": {"enabled": False},
            "blocks-file": None, "log-file": None, "start-difficulty": 1, "min-difficulty": 1,
            "vardiff": {"enabled": False},
        })
        return z.SoloServer(z.merge(cfg, over))

    async def asyncTearDown(self):
        await self.server.stop()
        self.node.close()

    async def login(self, login="N1addr.rig1", **extra):
        m = MockMiner(self.port)
        await m.connect()
        params = {"login": login, "pass": "x", "agent": "test", "algo": ["rx/zecnero2"]}
        params.update(extra)
        reply = await m.request("login", params)
        return m, reply

    async def test_login_job_format(self):
        m, reply = await self.login()
        job = reply["result"]["job"]
        self.assertEqual(reply["result"]["status"], "OK")
        self.assertEqual(len(job["blob"]), 280)
        self.assertEqual(job["algo"], "rx/zecnero2")
        self.assertEqual(job["seed_hash"], bytes.fromhex(SEED_4189)[::-1].hex())
        self.assertEqual(job["target"], "ffffffffffffffff")
        self.assertEqual(self.server.stats.workers["rig1"]["connections"], 1)
        m.close()

    async def test_miners_get_distinct_extranonce(self):
        a, ra = await self.login("a.one")
        b, rb = await self.login("b.two")
        ba, bb = bytes.fromhex(ra["result"]["job"]["blob"]), bytes.fromhex(rb["result"]["job"]["blob"])
        self.assertEqual(ba[:104], bb[:104])
        self.assertNotEqual(ba[112:120], bb[112:120])
        a.close()
        b.close()

    async def test_share_accept_duplicate_and_bad(self):
        m, reply = await self.login()
        job = reply["result"]["job"]
        ok = await m.request("submit", MockMiner.share(job, 7))
        self.assertEqual(ok["result"], {"status": "OK"})
        dup = await m.request("submit", MockMiner.share(job, 7))
        self.assertIn("Duplicate", dup["error"]["message"])
        bad = MockMiner.share(job, 8)
        bad["commitment"] = "33" * 32
        res = await m.request("submit", bad)
        self.assertIn("Invalid", res["error"]["message"])
        unknown = await m.request("submit", dict(MockMiner.share(job, 9), job_id="nope"))
        self.assertEqual(unknown["error"]["message"], "Unknown job")
        self.assertEqual(self.server.stats.accepted, 1)
        self.assertEqual(self.node.submitted, [])
        m.close()

    async def test_low_difficulty_share(self):
        m, reply = await self.login("a.rig+1000000000000")      # fixed difficulty
        job = reply["result"]["job"]
        self.assertNotEqual(job["target"], "ffffffffffffffff")
        res = await m.request("submit", MockMiner.share(job, 1, rx_hash=b"\x00" * 32))
        # a random value almost never meets 1e12
        self.assertIn("Low difficulty", res["error"]["message"])
        m.close()

    async def test_block_found_and_submitted(self):
        self.node.set(gbt_4189(target=self.EASY, longpollid="lp-easy"))
        await asyncio.sleep(0.3)
        m, reply = await self.login()
        job = reply["result"]["job"]
        res = await m.request("submit", MockMiner.share(job, 0x0d7f21))
        self.assertEqual(res["result"], {"status": "OK"})
        for _ in range(100):
            if self.node.submitted:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(len(self.node.submitted), 1)
        block = bytes.fromhex(self.node.submitted[0])
        self.assertEqual(block[108:112], struct.pack("<I", 0x0d7f21))
        self.assertEqual(block[:100], BLOCK_4189[:100])        # time is the server's
        self.assertEqual(block[104:108], BLOCK_4189[104:108])
        self.assertEqual(block[140:], BLOCK_4189[140:])
        self.assertEqual(self.server.stats.blocks[0]["result"], "accepted")
        m.close()

    async def test_block_kept_while_node_unreachable(self):
        self.server.retry_pause = 0.05
        self.node.fail_submits = 3
        self.node.set(gbt_4189(target=self.EASY, longpollid="lp-easy"))
        await asyncio.sleep(0.3)
        m, reply = await self.login()
        job = reply["result"]["job"]
        await m.request("submit", MockMiner.share(job, 1))
        await m.request("submit", MockMiner.share(job, 2))    # same height: not sent while 1 is pending
        for _ in range(100):
            if self.node.submitted:
                break
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.2)
        self.assertEqual(len(self.node.submitted), 1)
        self.assertEqual(bytes.fromhex(self.node.submitted[0])[108:112], struct.pack("<I", 1))
        self.assertEqual(self.server.stats.blocks[-1]["result"], "accepted")
        m.close()

    async def test_new_block_pushes_job_and_stale_shares(self):
        m, reply = await self.login()
        old = reply["result"]["job"]
        self.node.set(gbt_4189(target=self.HARD, height=4190, previousblockhash=HASH_4189, longpollid="lp-2"))
        job = await m.next_job()
        self.assertEqual(job["height"], 4190)
        res = await m.request("submit", MockMiner.share(old, 5))
        self.assertEqual(res["error"]["message"], "Block expired")
        res = await m.request("submit", MockMiner.share(job, 5))
        self.assertEqual(res["result"], {"status": "OK"})
        m.close()

    async def test_no_work_when_node_has_no_miner_address(self):
        await self.server.stop()
        self.node.error = {"code": 0, "message": "set miner_address under [mining] in zecnerod.toml"}
        self.server = self.make_server()
        await self.server.start()
        await asyncio.sleep(0.2)
        self.assertIsNone(self.server.template)
        self.assertIn("miner_address", self.server.node_status)
        self.port = self.server.bound_ports()[0]
        m, reply = await self.login()
        self.assertIn("no work yet", reply["error"]["message"])
        m.close()

    async def test_long_poll_follows_new_blocks(self):
        await self.server.stop()
        self.server = self.make_server(**{"long-poll": True})
        await self.server.start()
        await asyncio.sleep(0.2)
        self.port = self.server.bound_ports()[0]
        m, reply = await self.login()
        self.node.set(gbt_4189(target=self.HARD, height=4190, previousblockhash=HASH_4189, longpollid="lp-9"))
        job = await m.next_job()
        self.assertEqual(job["height"], 4190)
        m.close()

    async def test_keepalive_and_unauthenticated(self):
        m = MockMiner(self.port)
        await m.connect()
        res = await m.request("submit", {"job_id": "1"})
        self.assertEqual(res["error"]["message"], "Unauthenticated")
        await m.request("login", {"login": "x", "pass": "x"})
        res = await m.request("keepalived", {"id": "1"})
        self.assertEqual(res["result"]["status"], "KEEPALIVED")
        m.close()

    async def test_vardiff_raises_difficulty(self):
        await self.server.stop()
        self.server = self.make_server(**{"start-difficulty": 1, "vardiff": {
            "enabled": True, "target-time": 30, "retarget-time": 0.01, "variance": 0.3}})
        await self.server.start()
        await asyncio.sleep(0.2)
        self.port = self.server.bound_ports()[0]
        m, reply = await self.login()
        job = reply["result"]["job"]
        for n in range(3):
            await m.request("submit", MockMiner.share(job, n))
            await asyncio.sleep(0.02)
        self.assertTrue(m.jobs, "vardiff should have sent a new job")
        self.assertNotEqual(m.jobs[-1]["target"], "ffffffffffffffff")
        m.close()

    async def restart_with_vardiff(self, **over):
        await self.server.stop()
        self.server = self.make_server(**dict({"start-difficulty": 1, "vardiff": {
            "enabled": True, "target-time": 30, "retarget-time": 0.01, "variance": 0.3}}, **over))
        await self.server.start()
        await asyncio.sleep(0.2)
        self.port = self.server.bound_ports()[0]

    async def test_difficulty_survives_reconnect(self):
        await self.restart_with_vardiff()
        m, reply = await self.login("a.fast")
        self.assertEqual(reply["result"]["job"]["target"], "ffffffffffffffff")
        await asyncio.sleep(0.02)
        await m.request("submit", MockMiner.share(reply["result"]["job"], 1))
        m.close()
        # hold the difficulties still, so the logins below show what the worker was given
        self.server.cfg["vardiff"]["retarget-time"] = 60
        self.assertGreater(self.server.worker_diffs["fast"], 1)
        diff = self.server.worker_diffs["fast"]
        again, reply = await self.login("a.fast")
        self.assertEqual(reply["result"]["job"]["target"], z.target64_hex(z.diff_to_target64(diff)))
        other, reply = await self.login("a.other")
        self.assertEqual(reply["result"]["job"]["target"], "ffffffffffffffff")
        fixed, reply = await self.login("a.fast", **{"pass": "d=7"})
        self.assertEqual(reply["result"]["job"]["target"], z.target64_hex(z.diff_to_target64(7)))
        for c in (again, other, fixed):
            c.close()

    async def test_remembered_difficulties_are_bounded(self):
        for n in range(self.server.MAX_WORKER_DIFFS + 5):
            self.server.remember_diff("w%d" % n, n)
        self.assertEqual(len(self.server.worker_diffs), self.server.MAX_WORKER_DIFFS)
        self.assertNotIn("w0", self.server.worker_diffs)

    async def test_falls_back_to_interpreter(self):
        tried = []

        def fake(path, jit):
            tried.append(jit)
            if jit:
                raise RuntimeError("randomx_create_vm failed")
            return "interpreter"

        real, z.RandomXVerifier = z.RandomXVerifier, fake
        try:
            server = self.make_server(**{"randomx-lib": "lib.so"})
        finally:
            z.RandomXVerifier = real
        self.assertEqual((tried, server.verifier), ([True, False], "interpreter"))


if __name__ == "__main__":
    unittest.main()
