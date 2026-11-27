#!/usr/bin/env python3
"""Opens N loopback TCP sockets in total and keeps them open until interrupted.

Used for the performance measurements in docs/DEVELOPMENT.md §4.2. N counts every
socket created: one listener, connected client/server pairs (2 sockets each) and,
if needed, one extra listener so that exactly N sockets exist.
Uses only the Python 3 standard library and binds to 127.0.0.1 only.
"""
import argparse
import resource
import signal
import socket
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, required=True,
                        help="total number of sockets to create (>= 1)")
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count must be at least 1")

    # Raise the soft open-file limit up to the hard limit if needed (no privileges).
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = args.count + 64
    if soft != resource.RLIM_INFINITY and soft < wanted:
        new_soft = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))

    sockets = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    sockets.append(listener)
    address = listener.getsockname()

    try:
        while len(sockets) + 2 <= args.count:
            client = socket.create_connection(address)
            server, _ = listener.accept()
            sockets.extend((client, server))
        if len(sockets) < args.count:
            # Odd remainder: add one more listener so the total is exactly N.
            extra = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            extra.bind(("127.0.0.1", 0))
            extra.listen(1)
            sockets.append(extra)
    except OSError as error:
        print(f"stopped early: {error}", file=sys.stderr)

    if len(sockets) != args.count:
        print(f"socket-load: ERROR: created only {len(sockets)} of {args.count} sockets",
              file=sys.stderr)
        return 1
    print(f"socket-load: created {len(sockets)} sockets "
          f"(listener {address[0]}:{address[1]}); press Ctrl+C to release", flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        signal.pause()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
