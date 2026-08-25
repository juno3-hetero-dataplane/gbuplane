#!/usr/bin/env python3
# csv_scan_detector.py
# Zeek-like TCP scan detector for packet-by-packet CSV streams.
# Uses TRACE TIME exclusively (no wall-clock).

import csv
import argparse
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Tuple, Set, Deque
from typing import Optional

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

class ScanDetector:
    def __init__(self,
                 out_path: str, append: bool = False,
                 attempt_timeout_s=ATTEMPT_TIMEOUT_S,
                 window_expire_s=WINDOW_EXPIRE_S,
                 recent_ttl_s=RECENT_TTL_S,
                 suppress_s=SUPPRESS_S,
                 scan_threshold=SCAN_THRESHOLD,
                 knock_threshold=KNOCK_THRESHOLD,
                 debug_scanner: Optional[str] = None,
                 debug_flows_path: Optional[str] = None):
        self.attempt_timeout_s = attempt_timeout_s
        self.window_expire_s   = window_expire_s
        self.recent_ttl_s      = recent_ttl_s
        self.suppress_s        = suppress_s
        self.scan_threshold    = scan_threshold
        self.knock_threshold   = knock_threshold

        # Active handshake state per (scanner, victim, dport)
        self.active: Dict[Tuple[str,str,int], AttemptState] = {}

        # Rolling per-scanner window
        self.win: Dict[str, ScannerWindow] = {}

        # Recent de-dup per scanner: deque of (ts, (victim,port))
        self.recent: Dict[str, Deque[Tuple[float, Tuple[str,int]]]] = defaultdict(deque)

        # Post-alert suppression: scanner -> expiry (in TRACE TIME)
        self.suppress_until: Dict[str, float] = {}
        self.detected_scanners: Set[str] = set()
        
        # Output CSV
        self.out_file = open(out_path, "w", newline="")
        self.writer = csv.writer(self.out_file)
        self.writer.writerow(["timestamp", "scan_type", "scanner_ip", "ports", "victims", "unique_attempts"])

    def close(self):
        self.out_file.flush()
        self.out_file.close()

    # ---------- Core logic (everything uses TRACE TIME) ----------
    def _cleanup(self, now_ts: float):
        # (1) timeout active attempts with no SYN-ACK
        to_del = []
        for key, st in self.active.items():
            if st.closed:
                to_del.append(key)
                continue
            if not st.seen_synack and (now_ts - st.start_ts) >= self.attempt_timeout_s:
                scanner, victim, dport = key
                self._count_failed_attempt(scanner, victim, dport, st.start_ts)  # counts at start_ts; emits at now_ts inside
                st.closed = True
                to_del.append(key)
        for k in to_del:
            self.active.pop(k, None)

        # (2) expire rolling window entries
        for scanner, sw in list(self.win.items()):
            while sw.history and (now_ts - sw.history[0][0]) > self.window_expire_s:
                _, victim, dport = sw.history.popleft()
                if dport in sw.port_counts:
                    sw.port_counts[dport] -= 1
                    if sw.port_counts[dport] <= 0:
                        del sw.port_counts[dport]
            if not sw.history:
                self.win.pop(scanner, None)

        # (3) expire recent de-dup
        for scanner, dq in list(self.recent.items()):
            while dq and (now_ts - dq[0][0]) > self.recent_ttl_s:
                dq.popleft()
            if not dq:
                self.recent.pop(scanner, None)

        # (4) expire suppression
        for scanner in list(self.suppress_until.keys()):
            if now_ts >= self.suppress_until[scanner]:
                del self.suppress_until[scanner]

    def _is_suppressed(self, scanner: str, now_ts: float) -> bool:
        return now_ts < self.suppress_until.get(scanner, 0.0)

    def _recent_has(self, scanner: str, victim: str, dport: int, now_ts: float) -> bool:
        needle = (victim, dport)
        return any(entry[1] == needle for entry in self.recent.get(scanner, ()))

    def _recent_add(self, scanner: str, victim: str, dport: int, now_ts: float):
        self.recent[scanner].append((now_ts, (victim, dport)))

    def _count_failed_attempt(self, scanner: str, victim: str, dport: int, ts_of_attempt: float):
        # Use the ATTEMPT'S TRACE TIME as "now" for de-dup/suppress window start
        now_ts = ts_of_attempt  # <<< TRACE TIME, not wall clock
        if self._is_suppressed(scanner, now_ts):
            return
        if self._recent_has(scanner, victim, dport, now_ts):
            return
        self._recent_add(scanner, victim, dport, now_ts)

        sw = self.win.get(scanner)
        if sw is None:
            sw = ScannerWindow(first_seen=ts_of_attempt, attempts=set(),
                               port_counts=defaultdict(int),
                               victims=set(), history=deque())
            self.win[scanner] = sw

        key = (victim, dport)
        if key not in sw.attempts:
            sw.attempts.add(key)
            sw.victims.add(victim)
        sw.port_counts[dport] += 1
        sw.history.append((ts_of_attempt, victim, dport))

        self._evaluate(scanner, sw, now_ts)

    def _evaluate(self, scanner: str, sw: ScannerWindow, now_ts: float):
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

            port_str = ",".join(str(p) for p in sorted(ports)) if len(ports) <= 5 else f"{len(ports)} ports"
            victim_str = ",".join(sorted(victims)) if len(victims) <= 5 else f"{len(victims)} hosts"

            ts_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now_ts))
            self.detected_scanners.add(scanner)
            self.writer.writerow([ts_str, note, scanner, port_str, victim_str, total])
            self.out_file.flush()
            
            # Suppress and clear window (all in TRACE TIME)
            self.suppress_until[scanner] = now_ts + SUPPRESS_S
            self.win.pop(scanner, None)

    # ---------- Row ingestion (from CSV) ----------
    def handle_row(self, row: Dict[str, str], row_idx: int):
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

        except Exception:
            return

        # Periodic cleanup keyed to current TRACE ts
        if row_idx % CLEANUP_EVERY_N == 0:
            self._cleanup(ts)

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
                # rkey = (victim, scanner, sport) from responder packet
                scanner = dst   # original originator
                victim  = src   # original responder (now sending RST)
                dport2  = sport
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

# ---------- Runner (single CSV) ----------

def run_csv(det: ScanDetector, csv_path: str):
    last_ts = None
    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader, 1):
            # Track the max TRACE timestamp seen
            try:
                raw = float(row["timestamp"])
                ts = raw / 1e9 if raw > 1e12 else raw
                last_ts = ts if last_ts is None else max(last_ts, ts)
            except Exception:
                pass
            det.handle_row(row, i)
    # Final cleanup in TRACE TIME so pending SYNs can timeout
    if last_ts is not None:
        det._cleanup(last_ts + det.attempt_timeout_s + 1)
    det.close()

def main():
    ap = argparse.ArgumentParser(description="Zeek-like TCP scan detector for packet-by-packet CSV (trace-time only)")
    ap.add_argument("csv", help="Path to packet-by-packet CSV")
    ap.add_argument("--out", required=True, help="Output CSV for detections")
    ap.add_argument("--attempt-timeout", type=float, default=ATTEMPT_TIMEOUT_S)
    ap.add_argument("--window", type=float, default=WINDOW_EXPIRE_S)
    ap.add_argument("--recent-ttl", type=float, default=RECENT_TTL_S)
    ap.add_argument("--suppress", type=float, default=SUPPRESS_S)
    ap.add_argument("--scan-threshold", type=int, default=SCAN_THRESHOLD)
    ap.add_argument("--knock-threshold", type=int, default=KNOCK_THRESHOLD)
    args = ap.parse_args()

    det = ScanDetector(
        out_path=args.out,
        attempt_timeout_s=args.attempt_timeout,
        window_expire_s=args.window,
        recent_ttl_s=args.recent_ttl,
        suppress_s=args.suppress,
        scan_threshold=args.scan_threshold,
        knock_threshold=args.knock_threshold,
    )
    run_csv(det, args.csv)

if __name__ == "__main__":
    main()