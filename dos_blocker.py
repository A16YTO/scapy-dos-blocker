import argparse
from collections import defaultdict, deque
import socket
import subprocess
import sys
import time
from scapy.all import IP, conf, get_if_addr, sniff


def get_local_ips(iface: str) -> set[str]:
    ips = {"127.0.0.1"}
    try:
        local_ip = get_if_addr(iface)
        if local_ip and local_ip != "0.0.0.0":
            ips.add(local_ip)
    except Exception:
        pass
    return ips


def is_rule_present(src_ip: str) -> bool:
    check = subprocess.run(
        ["iptables", "-C", "INPUT", "-s", src_ip, "-j", "DROP"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return check.returncode == 0


def block_ip(src_ip: str, dry_run: bool) -> bool:
    if dry_run:
        print(f"[DRY-RUN] Would block {src_ip} via iptables")
        return True

    if is_rule_present(src_ip):
        return True

    try:
        subprocess.run(
            ["iptables", "-A", "INPUT", "-s", src_ip, "-j", "DROP"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        print(f"[BLOCKED] Added DROP rule for {src_ip}")
        return True
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.strip() if exc.stderr else str(exc)
        print(f"[ERROR] Failed to block {src_ip}: {err}", file=sys.stderr)
        return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scapy + iptables DoS rate blocker")
    parser.add_argument("-i", "--interface", default="eth0", help="Interface to sniff")
    parser.add_argument("-t", "--threshold", type=float, default=30.0, help="Packets/sec threshold")
    parser.add_argument("-w", "--window", type=float, default=2.0, help="Rolling window in seconds")
    parser.add_argument(
        "--allowlist",
        nargs="*",
        default=[],
        help="IP addresses never to block (space-separated)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Log blocks without modifying iptables")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    conf.verb = 0

    protected_ips = get_local_ips(args.interface) | set(args.allowlist)
    packet_times: dict[str, deque[float]] = defaultdict(deque)
    blocked_ips: set[str] = set()

    print(
        f"Monitoring {args.interface} | threshold={args.threshold} pkt/s | "
        f"window={args.window}s | dry_run={args.dry_run}"
    )

    def handle_packet(pkt) -> None:
        if IP not in pkt:
            return

        src_ip = pkt[IP].src
        if src_ip in protected_ips or src_ip in blocked_ips:
            return

        now = time.monotonic()
        window_q = packet_times[src_ip]
        window_q.append(now)

        cutoff = now - args.window
        while window_q and window_q[0] < cutoff:
            window_q.popleft()

        rate = len(window_q) / args.window
        if rate > args.threshold:
            print(f"[ALERT] {src_ip} hit {rate:.2f} pkt/s (threshold: {args.threshold})")
            if block_ip(src_ip, args.dry_run):
                blocked_ips.add(src_ip)
                window_q.clear()

    try:
        sniff(iface=args.interface, filter="ip", prn=handle_packet, store=False)
    except PermissionError:
        print("[ERROR] Root privileges are required to sniff packets.", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"[ERROR] Interface error on {args.interface}: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nStopped monitoring cleanly.")


if __name__ == "__main__":
    main()