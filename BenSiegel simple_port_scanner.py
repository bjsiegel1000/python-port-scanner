#!/usr/bin/env python3
# simple_port_scanner.py
# Author: Ben Siegel
# Purpose: Lightweight, educational port scanner for learning offensive-security reconnaissance.
# License: For educational use only. Do not scan systems without explicit permission.

import argparse
import socket
import sys
import threading
import queue
from datetime import datetime

def parse_ports(ports_str):
    """Parse ports input like '22,80,443,1000-1010' into a sorted list of ints."""
    ports = set()
    for part in ports_str.split(','):
        part = part.strip()
        if '-' in part:
            a, b = part.split('-', 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)

def worker(host, q, timeout, results_lock, open_ports):
    while True:
        try:
            port = q.get_nowait()
        except queue.Empty:
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((host, port))
                if result == 0:
                    with results_lock:
                        open_ports.append(port)
        except KeyboardInterrupt:
            return
        except Exception:
            pass
        finally:
            q.task_done()

def scan_host(host, ports, timeout=0.5, threads=100):
    q = queue.Queue()
    for p in ports:
        q.put(p)

    open_ports = []
    results_lock = threading.Lock()
    thread_list = []

    for _ in range(min(threads, q.qsize())):
        t = threading.Thread(target=worker, args=(host, q, timeout, results_lock, open_ports), daemon=True)
        thread_list.append(t)
        t.start()

    q.join()

    for t in thread_list:
        t.join(timeout=0.1)

    return sorted(open_ports)

def resolve_host(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {target}")

def main():
    parser = argparse.ArgumentParser(description="Simple educational port scanner (use responsibly).")
    parser.add_argument("target", help="Target hostname or IPv4 address (e.g. example.com or 192.168.1.1)")
    parser.add_argument("-p", "--ports", default="22,80,443,3389", help="Comma-separated ports and ranges. Example: 22,80,8000-8010")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Connection timeout in seconds (default: 0.5)")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of worker threads (default: 100)")
    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except Exception as e:
        print(f"Error parsing ports: {e}")
        sys.exit(1)

    try:
        ip = resolve_host(args.target)
    except ValueError as e:
        print(e)
        sys.exit(1)

    print(f"Scanning target: {args.target} ({ip})")
    print(f"Ports to scan: {len(ports)} ports. Timeout: {args.timeout}s. Threads: {args.threads}")
    start = datetime.now()
    open_ports = scan_host(ip, ports, timeout=args.timeout, threads=args.threads)
    duration = datetime.now() - start

    if open_ports:
        print("\n[+] Open ports:")
        for p in open_ports:
            print(f"    - {p}")
    else:
        print("\n[-] No open ports found (within scanned set and timeout).")

    print(f"\nScan finished in {duration}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        sys.exit(0)
