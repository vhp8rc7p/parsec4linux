"""Offline signaling checks. Run with python3 tools/test_ice.py."""
import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

import kessel_probe as host


class CandidateTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ws = AsyncMock()
        self.udp = host.UdpLogger()
        self.udp.punch_tasks = {}
        self.udp._punch = AsyncMock()
        for change in (
            patch.object(host, "UDP", self.udp),
            patch.object(host, "DEBUG_LOGS", False),
            patch.object(host, "PENDING_CANDS", {}),
            patch.object(host, "ATTEMPT", dict(id="a", peer="client", ws=self.ws, sent=set())),
        ):
            change.start()
            self.addCleanup(change.stop)

    def message(self, **kwargs):
        data = dict(ip="::ffff:192.0.2.1", port=50533, from_stun=True, sync=False)
        data.update(kwargs)
        return dict(payload=dict(attempt_id="a", data=data))

    async def test_sync_preserves_wire_address_and_checks_ipv4(self):
        await host.handle_candex(self.message())
        await asyncio.gather(*self.udp.punch_tasks.values())
        self.udp._punch.assert_awaited_once_with(("192.0.2.1", 50533))
        self.ws.send.assert_awaited_once()
        reply = json.loads(self.ws.send.await_args.args[0])
        self.assertEqual(reply, host.envelope("candex", "client", {"attempt_id": "a"},
                         dict(ip="::ffff:192.0.2.1", port=50533, lan=False,
                              from_stun=False, sync=True)))

    async def test_no_sync_loop_or_self_check(self):
        host.ATTEMPT["sent"].add(("192.0.2.1", 50533))
        await host.handle_candex(self.message(sync=True, from_stun=False))
        self.ws.send.assert_not_awaited()
        self.assertFalse(self.udp.punch_tasks)

    async def test_early_candidate_survives_until_offer(self):
        host.ATTEMPT.clear()
        await host.handle_candex(self.message())
        self.ws.send.assert_not_awaited()
        self.udp.reset_session = Mock()
        self.udp.public_ready = asyncio.Event()
        self.udp.public_ready.set()
        self.udp.public = {}
        self.udp.peer_mapping = None
        offer = dict(attempt_id="a", user=dict(name="test"), data=dict(creds={}))
        offer["from"] = "client"
        with patch.object(host, "lan_ip", return_value="192.0.2.2"):
            await host.handle_offer(self.ws, dict(payload=offer), Mock(port=8000))
        await asyncio.gather(*self.udp.punch_tasks.values())
        self.assertTrue(json.loads(self.ws.send.await_args.args[0])["payload"]["data"]["sync"])
        self.assertFalse(host.PENDING_CANDS)

    def test_distinct_recent_mappings(self):
        now = time.monotonic()
        a, b = ("192.0.2.1", 8000), ("192.0.2.2", 8000)
        self.udp.public = {1: (a, now), 2: (b, now), 3: (b, now), 4: (("192.0.2.3", 1), now-90)}
        self.assertEqual(self.udp.public_endpoints(), [b, a])


if __name__ == "__main__":
    unittest.main()
