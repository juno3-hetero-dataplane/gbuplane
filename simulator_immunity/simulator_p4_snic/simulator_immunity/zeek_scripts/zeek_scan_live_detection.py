#!/usr/bin/env python3
# csv_scan_detector.py
# Zeek-like TCP scan detector for packet-by-packet CSV streams.

import csv
import argparse
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Tuple, Set, Deque, Optional

# ---------- Defaults (tune as needed) ----------
ATTEMPT_TIMEOUT_S = 5            # wait for SYN-ACK before declaring failed attempt
WINDOW_EXPIRE_S   = 15 * 60      # rolling window (Zeek scan_timeout ~15m)
RECENT_TTL_S      = 60           # de-dup immediate repeats per scanner
SUPPRESS_S        = 60 * 60      # suppress further alerts for scanner after detection
SCAN_THRESHOLD    = 25           # unique (victim,port) attempts in window
KNOCK_THRESHOLD   = 20           # attempts to same port across many hosts
CLEANUP_EVERY_N   = 1000         # housekeeping frequency (rows)

# ---------- State models ----------
@dataclass
class AttemptState:
    start_ts: float
    seen_synack: bool = False
    closed: bool = False

@dataclass
class ScannerWindow:
    first_seen: float
    attempts: Set[Tuple[str, int]]                 # (victim, port) set
    port_counts: Dict[int, int]                    # port -> count
    victims: Set[str]                              # victim set (best-effort)
    history: Deque[Tuple[float, str, int]]         # (ts, victim, port) for expiry

class ZeekScanDetector:
    def __init__(self,
                 out_path: str,
                 attempt_timeout_s=ATTEMPT_TIMEOUT_S,
                 window_expire_s=WINDOW_EXPIRE_S,
                 recent_ttl_s=RECENT_TTL_S,
                 suppress_s=SUPPRESS_S,
                 scan_threshold=SCAN_THRESHOLD,
                 knock_threshold=KNOCK_THRESHOLD):
        self.attempt_timeout_s = attempt_timeout_s
        self.window_expire_s   = window_expire_s
        self.recent_ttl_s      = recent_ttl_s
        self.suppress_s        = suppress_s
        self.scan_threshold    = scan_threshold
        self.knock_threshold   = knock_threshold
        self.known_scanners = set()

        # Active handshake state per (scanner, victim, dport)
        self.active: Dict[Tuple[str,str,int], AttemptState] = {}

        # Rolling per-scanner window
        self.win: Dict[str, ScannerWindow] = {}

        # Recent de-dup per scanner: deque of (ts, (victim,port))
        self.recent: Dict[str, Deque[Tuple[float, Tuple[str,int]]]] = defaultdict(deque)

        # Post-alert suppression: scanner -> expiry
        self.suppress_until: Dict[str, float] = {}
        
        # ---- NEW: open output file ----
        self.out_file = open(out_path, "w", newline="")
        self.writer = csv.writer(self.out_file)
        self.writer.writerow(["timestamp", "scan_type", "scanner_ip", "ports", "victims", "unique_attempts"])

    def close(self):
        self.out_file.close()
        
    # ---------- Core logic ----------
    def _now(self) -> float:
        return time.time()

    def _cleanup(self, now: float):
        # (1) timeout active attempts with no SYN-ACK
        to_del = []
        for key, st in self.active.items():
            if st.closed:
                to_del.append(key)
                continue
            if not st.seen_synack and (now - st.start_ts) >= self.attempt_timeout_s:
                # timeout => failed attempt
                scanner, victim, dport = key
                self._count_failed_attempt(scanner, victim, dport, st.start_ts)
                st.closed = True
                to_del.append(key)
        for k in to_del:
            self.active.pop(k, None)

        # (2) expire rolling window entries
        for scanner, sw in list(self.win.items()):
            while sw.history and (now - sw.history[0][0]) > self.window_expire_s:
                _, victim, dport = sw.history.popleft()
                # degrade counts conservatively
                if (victim, dport) in sw.attempts:
                    # We keep attempts set as a logical presence; counts track current window
                    pass
                if dport in sw.port_counts:
                    sw.port_counts[dport] -= 1
                    if sw.port_counts[dport] <= 0:
                        del sw.port_counts[dport]
            if not sw.history:
                # drop empty scanners to save memory
                self.win.pop(scanner, None)

        # (3) expire recent de-dup
        for scanner, dq in list(self.recent.items()):
            while dq and (now - dq[0][0]) > self.recent_ttl_s:
                dq.popleft()
            if not dq:
                self.recent.pop(scanner, None)

        # (4) expire suppression
        for scanner in list(self.suppress_until.keys()):
            if now >= self.suppress_until[scanner]:
                del self.suppress_until[scanner]

    def _is_suppressed(self, scanner: str, now: float) -> bool:
        return now < self.suppress_until.get(scanner, 0.0)

    def _recent_has(self, scanner: str, victim: str, dport: int, now: float) -> bool:
        needle = (victim, dport)
        return any(entry[1] == needle for entry in self.recent.get(scanner, ()))

    def _recent_add(self, scanner: str, victim: str, dport: int, now: float):
        self.recent[scanner].append((now, (victim, dport)))

    def _count_failed_attempt(self, scanner: str, victim: str, dport: int, ts: float):
        now = self._now()
        if self._is_suppressed(scanner, now):
            return
        if self._recent_has(scanner, victim, dport, now):
            return
        self._recent_add(scanner, victim, dport, now)

        sw = self.win.get(scanner)
        if sw is None:
            sw = ScannerWindow(first_seen=ts, attempts=set(),
                               port_counts=defaultdict(int),
                               victims=set(), history=deque())
            self.win[scanner] = sw

        key = (victim, dport)
        if key not in sw.attempts:
            sw.attempts.add(key)
            sw.victims.add(victim)
        sw.port_counts[dport] += 1
        sw.history.append((ts, victim, dport))

        self._evaluate(scanner, sw, now)

    def _evaluate(self, scanner: str, sw: ScannerWindow, now: float):
        total = len(sw.attempts)  # unique (victim,port)
        is_knock = any(cnt >= self.knock_threshold for cnt in sw.port_counts.values())
        if total >= self.scan_threshold or is_knock:
            ports = {p for _, p in sw.attempts}
            victims = {v for v, _ in sw.attempts}
            if len(ports) == 1:
                note = "Address Scan"
            elif len(victims) == 1:
                note = "Port Scan"
            else:
                note = "Random Scan"

            # Emit a concise CSV-like line (stdout). Adjust as needed.
            if len(ports) <= 5:
                port_str = ",".join(str(p) for p in sorted(ports))
            else:
                port_str = f"{len(ports)} ports"
            if len(victims) <= 5:
                victim_str = ",".join(sorted(victims))
            else:
                victim_str = f"{len(victims)} hosts"

            ts_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))
            # print(f"{ts_str},{note},{scanner},{port_str},{victim_str},unique={total}", flush=True)
            # ---- CHANGED: write to CSV instead of print ----
            self.known_scanners.add(scanner)
            self.writer.writerow([ts_str, note, scanner, port_str, victim_str, total])
            self.out_file.flush()
            
            # Suppress and clear window
            self.suppress_until[scanner] = now + SUPPRESS_S
            self.win.pop(scanner, None)

    # ---------- Row ingestion (from CSV) ----------
    def process_row(self, row: Dict[str, str], row_idx: int):
        """
        Interpret a single packet row. Expected fields:
          src_ip, dst_ip, src_port, dst_port, ip_proto, timestamp,
          syn, syn_ack, ack_flag, rst  (and others ignored)
        """
        try:
            if row.get("ip_proto") and int(row["ip_proto"]) != 6:
                return  # TCP only
            src = row["src_ip"]
            dst = row["dst_ip"]
            sport = int(row["src_port"])
            dport = int(row["dst_port"])

            # timestamp: ns or s
            raw_ts = float(row["timestamp"])
            ts = raw_ts / 1e9 if raw_ts > 1e12 else raw_ts  # crude ns detector

            syn      = int(row.get("syn", 0)) == 1
            syn_ack  = int(row.get("syn_ack", 0)) == 1
            ack_flag = int(row.get("ack_flag", 0)) == 1
            rst      = int(row.get("rst", 0)) == 1

        except Exception as e:
            # Skip malformed rows silently, or print to stderr if you prefer.
            return

        # Periodic cleanup keyed to current ts
        if row_idx % CLEANUP_EVERY_N == 0:
            self._cleanup(ts)

        # Map to Zeek-like state machine (packet-direction aware)
        # key  = (scanner, victim, dport)  ; rkey = reverse
        key  = (src, dst, dport)
        rkey = (dst, src, sport)

        # 1) Initial SYN from originator (no ACK/RST)
        if syn and not ack_flag and not rst:
            if key not in self.active:
                self.active[key] = AttemptState(start_ts=ts)
            return

        # 2) Responder SYN-ACK marks progress
        if syn_ack:
            st = self.active.get(rkey)
            if st and not st.closed:
                st.seen_synack = True
            return

        # 3) Responder RST *before* SYN-ACK => immediate fail
        if rst:
            st = self.active.get(rkey)
            if st and not st.closed and not st.seen_synack:
                # count failed attempt against originator (scanner=dst? careful)
                # rkey = (victim, scanner, sport); the scanner is the original src=dst in rkey
                scanner = dst   # original originator
                victim  = src   # original responder (now sending RST)
                dport2  = sport # original dst port is sport in reverse packet
                self._count_failed_attempt(scanner, victim, dport2, st.start_ts)
                st.closed = True
                del self.active[rkey]
            return

        # 4) Originator ACK after SYN-ACK => success; close without counting
        if ack_flag:
            st = self.active.get(key)
            if st and st.seen_synack and not st.closed:
                st.closed = True
                del self.active[key]
            return
        # other packets ignored

# ---------- CLI / runner ----------

def run_csv(det: ZeekScanDetector, csv_path: str):
    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, 1):
            det.process_row(row, i)
        # Final cleanup pass on file end
        det._cleanup(det._now())
    det.close()   # ---- NEW ----

def main():
    ap = argparse.ArgumentParser(description="Zeek-like TCP scan detector for packet-by-packet CSV")
    ap.add_argument("csv", help="Path to packet-by-packet CSV")
    ap.add_argument("--out", required=True, help="Output CSV for detections")  # ---- NEW ----
    ap.add_argument("--attempt-timeout", type=float, default=ATTEMPT_TIMEOUT_S)
    ap.add_argument("--window", type=float, default=WINDOW_EXPIRE_S)
    ap.add_argument("--recent-ttl", type=float, default=RECENT_TTL_S)
    ap.add_argument("--suppress", type=float, default=SUPPRESS_S)
    ap.add_argument("--scan-threshold", type=int, default=SCAN_THRESHOLD)
    ap.add_argument("--knock-threshold", type=int, default=KNOCK_THRESHOLD)
    args = ap.parse_args()

    det = ZeekScanDetector(
        out_path=args.out,  # ---- NEW ----
        attempt_timeout_s=args.attempt_timeout,
        window_expire_s=args.window,
        recent_ttl_s=args.recent_ttl,
        suppress_s=args.suppress,
        scan_threshold=args.scan_threshold,
        knock_threshold=args.knock_threshold,
    )
    run_csv(det, args.csv)
    # print("known_scanners:", det.known_scanners)

if __name__ == "__main__":
    main()
    