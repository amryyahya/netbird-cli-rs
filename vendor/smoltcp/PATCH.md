# Changes to smoltcp 0.13.1

This is the published crate (license: 0BSD, see `LICENSE-0BSD.txt`) without its examples and
integration tests, plus `smoltcp.patch`. NetBird relays drop the oldest queued packets when a
receiver falls behind, and the published version recovers badly from that: it sends everything
after the gap again, takes the resulting duplicate ACKs for another loss, and starts over. In
tests, more than half of the upload traffic was repeats and about one upload in five stalled.

- Fast recovery follows RFC 6582 (NewReno): each lost segment is sent once, and
  duplicate ACKs of the same loss, or after a timeout, do not start another recovery.
- The congestion window limits the data in flight. Before, it was only compared with the data
  still to be sent, so it never limited anything.
- The Reno controller follows RFC 5681: one reduction for each loss, one segment of growth
  for each window.

`test_fast_retransmit_after_triple_duplicate_ack` expected the old behavior and was changed.
To run the crate's tests: `cargo test --lib --features socket-tcp-reno` in this directory.
