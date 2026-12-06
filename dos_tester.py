import argparse
import sys
import time
from scapy.all import Ether, IP, TCP, conf, sendp


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scapy Layer-2 traffic generator for DoS testing")
    parser.add_argument("-t", "--target", default="10.10.10.1", help="Target IPv4 address")
    parser.add_argument("-i", "--iface", default="eth0", help="Outgoing network interface")
    parser.add_argument("-c", "--count", type=int, default=1000, help="Max packets to send")
    parser.add_argument("-d", "--duration", type=float, default=3.0, help="Max run time in seconds")
    parser.add_argument("-p", "--dport", type=int, default=80, help="Destination TCP port")
    parser.add_argument("--syn", action="store_true", help="Set TCP SYN flag instead of default flags")
    parser.add_argument(
        "--interval",
        type=float,
        default=0.0,
        help="Optional sleep delay between packets in seconds",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.count <= 0 or args.duration <= 0:
        print("[ERROR] --count and --duration must be greater than 0.", file=sys.stderr)
        sys.exit(1)

    conf.verb = 0
    tcp_layer = TCP(dport=args.dport, flags="S" if args.syn else "")
    frame = Ether() / IP(dst=args.target) / tcp_layer

    start_time = time.monotonic()
    deadline = start_time + args.duration
    sent = 0

    print(
        f"Sending up to {args.count} packets to {args.target}:{args.dport} "
        f"on {args.iface} (max {args.duration}s)..."
    )

    try:
        while sent < args.count and time.monotonic() < deadline:
            sendp(frame, iface=args.iface, verbose=0)
            sent += 1

            if sent % 100 == 0:
                print(f"Sent {sent} packets...")

            if args.interval > 0:
                time.sleep(args.interval)
    except PermissionError:
        print("[ERROR] Root privileges are required to send raw frames.", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"[ERROR] Failed sending on {args.iface}: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nInterrupted by user.")

    elapsed = max(time.monotonic() - start_time, 1e-6)
    rate = sent / elapsed
    print(f"Summary: {sent} packets sent in {elapsed:.2f}s ({rate:.2f} pkt/s)")


if __name__ == "__main__":
    main()