"""Regression tests for a stalled video reader after packet loss."""
import collections
import unittest
from unittest.mock import Mock

import kessel_probe as host
from parsec4linux import feedback, video


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.udp = host.UdpLogger()
        self.udp.acks = feedback.AckTracker()
        self.udp.unacked = collections.defaultdict(dict)
        self.udp.rtt_ms = 15
        self.udp._note_rtt = Mock()
        self.udp.transport = Mock()
        self.udp.session = Mock()
        self.udp.peer = ("192.0.2.1", 8000)
        self.udp.retx_total = 0
        self.channel = video.PRIMARY_CHANNEL
        self.pending = self.udp.unacked[self.channel]

    def ack(self, next_needed):
        vector = [0] * feedback.NUM_CHANNELS
        vector[self.channel] = next_needed
        self.udp.acks.apply_feedback(feedback.build_feedback(vector))
        self.udp._release_acked(1.0)

    def test_zero_does_not_release_first_fragment(self):
        self.pending[0] = (b"first", 0, 0)
        self.ack(0)
        self.assertIn(0, self.pending)
        self.ack(1)
        self.assertFalse(self.pending)

    def test_gap_is_retransmitted_then_released(self):
        # An audio ACK carries the video reader's position too. The first
        # missing video packet must survive while audio continues to advance.
        self.pending[15227] = (b"previous", 0, 0)
        self.pending[15228] = (b"missing", 0, 0)
        self.pending[15229] = (b"following", 0, 0)
        vector = [1446, 15228, 6109] + [0] * (feedback.NUM_CHANNELS - 3)
        self.udp.acks.apply_feedback(feedback.build_message_ack(vector, 2, 6108))
        self.udp._retransmit_due(1.0)
        self.assertEqual(list(self.pending), [15228, 15229])
        self.assertEqual(self.udp.session.encrypt.call_args_list[0].args[0], b"missing")
        self.ack(15230)
        self.assertFalse(self.pending)

    def test_long_loss_does_not_abandon_video(self):
        self.pending[0] = (b"first", 0, host.MAX_RETX)
        self.udp._retransmit_due(5.0)
        self.assertEqual(self.pending[0][2], host.MAX_RETX + 1)


if __name__ == "__main__":
    unittest.main()
