#!/usr/bin/env python3
# csv_scan_detector.py
# Zeek-like TCP scan detector for packet-by-packet CSV streams.
# Supports single CSV (--csv) or a directory of chunked CSVs (--dir).
# Writes detections to an output CSV file.
#
# Extended version:
# - Supports debug mode for a specific scanner IP (via --debug-scanner).
# - On detection for that IP, writes full packet rows of failed attempts
#   that contributed to the scan into a separate CSV (via --debug-flows).

import csv
import argparse
import time
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, Tuple, Set, Deque, Optional, Iterable, List

# ---------- Defaults ----------
ATTEMPT_TIMEOUT_S = 1          # time to wait for SYN-ACK before declaring failure (trace seconds)
WINDOW_EXPIRE_S   = 15 * 60    # not fully windowed for counts, but used to clear stale scanner entries
RECENT_TTL_S      = 60         # de-dup same (victim,dport) per scanner within this TTL (trace seconds)
SUPPRESS_S        = 60 * 60    # suppress re-detection of same scanner for this long
SCAN_THRESHOLD    = 25
KNOCK_THRESHOLD   = 20         # 4, 21:3. 22:2
CLEANUP_EVERY_N   = 100000
DEFAULT_PATTERN   = r"^chunk_(\d+)\.csv$"

# ---------- Debug selector ----------

# Flow suffix you care about (the part after the chunk/line prefix)
DEBUG_FLOW_SUFFIX = "20.142.81.7-203.66.129.0-443-18099"

def is_debug_flow(row: Dict[str, str]) -> bool:
    """
    Return True if this CSV row belongs to the flow we want to debug.
    flow_id often looks like: '20.142.81.7-203.66.129.0-443-18099'
    so we match using endswith().
    """
    fid = (row.get("flow_id") or "").strip()
    return fid.endswith(DEBUG_FLOW_SUFFIX)

@dataclass
class AttemptState:
    start_ts: float
    seen_synack: bool = False
    closed: bool = False
    row: Optional[Dict[str, str]] = None  # store the SYN row (or canonical row) for debug/full-row output


@dataclass
class ScannerWindow:
    first_seen: float
    attempts: Set[Tuple[str, int]]              # (victim_ip, dport)
    port_counts: Dict[int, int]                 # dport -> count
    victims: Set[str]
    history: Deque[Tuple[float, str, int]]      # (ts, victim, dport) for rough timing / cleanup
    rows: List[Dict[str, str]]                  # full packet rows for each failed attempt (for debug)


class ScanDetector:
    def __init__(self, out_path: str, append: bool = False,
                 attempt_timeout_s: float = ATTEMPT_TIMEOUT_S,
                 window_expire_s: float = WINDOW_EXPIRE_S,
                 recent_ttl_s: float = RECENT_TTL_S,
                 suppress_s: float = SUPPRESS_S,
                 scan_threshold: int = SCAN_THRESHOLD,
                 knock_threshold: int = KNOCK_THRESHOLD,
                 debug_scanner: Optional[str] = None,
                 debug_flows_path: Optional[str] = None):
        self.attempt_timeout_s = attempt_timeout_s
        self.window_expire_s   = window_expire_s
        self.recent_ttl_s      = recent_ttl_s
        self.suppress_s        = suppress_s
        self.scan_threshold    = scan_threshold
        self.knock_threshold   = knock_threshold

        self.active: Dict[Tuple[str, str, int], AttemptState] = {}
        self.win: Dict[str, ScannerWindow] = {}
        self.recent: Dict[str, Deque[Tuple[float, Tuple[str, int]]]] = defaultdict(deque)
        self.suppress_until: Dict[str, float] = {}
        self.detected_scanners: Set[str] = set()
        self.last_cleanup_ts: Optional[float] = None

        # Debug configuration
        self.debug_scanner: Optional[str] = debug_scanner
        self.debug_flows_path: Optional[str] = debug_flows_path
        self._debug_flows_file = None
        self.debug_flows_writer: Optional[csv.DictWriter] = None

        # open output CSV (append-safe with header handling)
        mode = "a" if append else "w"
        write_header = True
        if append and os.path.exists(out_path) and os.path.getsize(out_path) > 0:
            write_header = False
        self.out_file = open(out_path, mode, newline="")
        self.writer = csv.writer(self.out_file)
        if write_header:
            self.writer.writerow(["timestamp", "scan_type", "scanner_ip", "ports", "victims", "unique_attempts"])

    def _ensure_debug_writer(self, sample_row: Dict[str, str]):
        """Lazy-init the debug flows file + DictWriter using the keys of sample_row."""
        if not self.debug_flows_path:
            return
        if self._debug_flows_file is None:
            self._debug_flows_file = open(self.debug_flows_path, "w", newline="")
            fieldnames = list(sample_row.keys())
            self.debug_flows_writer = csv.DictWriter(self._debug_flows_file, fieldnames=fieldnames)
            self.debug_flows_writer.writeheader()

    def close(self):
        try:
            self.out_file.flush()
            if self._debug_flows_file is not None:
                self._debug_flows_file.flush()
                self._debug_flows_file.close()
        finally:
            self.out_file.close()

    def _cleanup(self, now: float):
        # (1) timeout active attempts with no SYN-ACK
        to_del = []
        for key, st in self.active.items():
            if st.closed:
                to_del.append(key)
                continue
            if not st.seen_synack and (now - st.start_ts) >= self.attempt_timeout_s:
                scanner, victim, sport, dport = key
                if st.row is not None and is_debug_flow(st.row):
                    print(now, st.start_ts, now - st.start_ts, self.attempt_timeout_s)
                    print(f"[DBG TIMEOUT] key={key} start_ts={st.start_ts} now={now} "
                          f"delta={now - st.start_ts} seen_synack={st.seen_synack} "
                          f"flow_id={st.row.get('flow_id')}")
                self._count_failed_attempt(scanner, victim, dport, st.start_ts, st.row)
                st.closed = True
                to_del.append(key)
        for k in to_del:
            self.active.pop(k, None)

        # (2) expire rolling window entries (only controls lifetime of win entries)
        for scanner, sw in list(self.win.items()):
            while sw.history and (now - sw.history[0][0]) > self.window_expire_s:
                sw.history.popleft()
            if not sw.history:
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
        return any(entry[1] == (victim, dport) for entry in self.recent.get(scanner, ()))

    def _recent_add(self, scanner: str, victim: str, dport: int, now: float):
        self.recent[scanner].append((now, (victim, dport)))

    def _count_failed_attempt(self, scanner: str, victim: str, dport: int,
                              ts: float, row: Optional[Dict[str, str]]):
        # ts is trace time (not wall time)
        if row is not None and is_debug_flow(row):
            print(f"[DBG FAIL] scanner={scanner} victim={victim} dport={dport} ts={ts} flow_id={row.get('flow_id')}")
        now = ts
        if self._is_suppressed(scanner, now):
            return
        if self._recent_has(scanner, victim, dport, now):
            return
        self._recent_add(scanner, victim, dport, now)

        sw = self.win.get(scanner)
        if sw is None:
            sw = ScannerWindow(
                first_seen=ts,
                attempts=set(),
                port_counts=defaultdict(int),
                victims=set(),
                history=deque(),
                rows=[]
            )
            self.win[scanner] = sw
        attempt = (victim, dport)

        # --- DEBUG: check dedup for this scanner/victim/port ---
        if scanner == "202.9.255.118" and victim == "35.185.31.168" and dport == 443:
            already = attempt in sw.attempts
            print(
                f"[DBG ATTEMPT] scanner={scanner} victim={victim} dport={dport} "
                f"already_in_attempts={already} total_before={len(sw.attempts)}"
            )

        sw.attempts.add((victim, dport))
        sw.port_counts[dport] += 1
        sw.victims.add(victim)
        sw.history.append((ts, victim, dport))
        if row is not None:
            sw.rows.append(dict(row))

        self._evaluate(scanner, sw, now)

    def _evaluate(self, scanner: str, sw: ScannerWindow, now: float):
        total = len(sw.attempts)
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
            ts_str = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now))

            if self.debug_scanner and scanner == self.debug_scanner:
                print(f"[DEBUG] Scan triggered for {scanner} at {ts_str}")
                print(f"[DEBUG]  Scan type: {note}")
                print(f"[DEBUG]  Unique attempts: {total}")
                print(f"[DEBUG]  Victims: {victim_str}")
                print(f"[DEBUG]  Ports: {port_str}")
                if sw.rows:
                    self._ensure_debug_writer(sw.rows[0])
                    if self.debug_flows_writer is not None:
                        for r in sw.rows:
                            self.debug_flows_writer.writerow(r)

            self.detected_scanners.add(scanner)
            self.writer.writerow([ts_str, note, scanner, port_str, victim_str, total])
            self.out_file.flush()

            self.suppress_until[scanner] = now + SUPPRESS_S
            self.win.pop(scanner, None)

    def handle_row(self, row: Dict[str, str], row_idx: int):
        label = (row.get("attack_type") or "").strip().lower()
        if "not_classified" in label:
            return
        
        try:
            if row.get("ip_proto") and int(row["ip_proto"]) != 6:
                return
            src = row["src_ip"]
            dst = row["dst_ip"]
            sport = int(row["src_port"])
            dport = int(row["dst_port"])
            raw_ts = float(row["timestamp"])
            ts = raw_ts / 1e9 if raw_ts > 1e12 else raw_ts
            syn      = int(row.get("syn", 0)) == 1
            raw_syn_ack = int(row.get("syn_ack", 0)) == 1
            ack_flag = int(row.get("ack_flag", 0)) == 1
            rst      = int(row.get("rst", 0)) == 1
            syn_ack = raw_syn_ack or (syn and ack_flag and not rst)
        except Exception:
            return
        
        # 4-tuple: (scanner_ip, victim_ip, scanner_port, victim_port)
        key  = (src, dst, sport, dport)
        rkey = (dst, src, dport, sport)

        # 1) initial SYN from originator
        if syn and not ack_flag and not rst:
            if key not in self.active:
                self.active[key] = AttemptState(start_ts=ts, row=dict(row))
                if is_debug_flow(row):
                    print(f"[DBG SYN] new attempt key={key} ts={ts} flow_id={row.get('flow_id')}")
            return

        # 2) responder SYN-ACK
        if syn_ack:
            st = self.active.get(rkey)
            if is_debug_flow(row):
                print(f"[DBG SYN-ACK] rkey={rkey} ts={ts} exists_in_active={bool(st)} flow_id={row.get('flow_id')}")
            if st and not st.closed:
                st.seen_synack = True
            return

        # 3) responder RST before SYN-ACK => immediate failure
        if rst:
            st = self.active.get(rkey)
            if st and not st.closed and not st.seen_synack:
                scanner = dst   # original originator
                victim  = src   # original responder (now sending RST)
                dport2  = sport
                row_for_debug = st.row if st.row is not None else row
                self._count_failed_attempt(scanner, victim, dport2, st.start_ts, row_for_debug)
                st.closed = True
                del self.active[rkey]
            return

        # 4) originator ACK after SYN-ACK => success, not a failed attempt
        if ack_flag:
            st = self.active.get(key)
            if st and st.seen_synack and not st.closed:
                st.closed = True
                del self.active[key]
            return
        
        # check at the end of processing:
        # if row_idx % CLEANUP_EVERY_N == 0:
        #     self._cleanup(ts)
            
        if ts is not None:
            if self.last_cleanup_ts is None:
                self.last_cleanup_ts = ts
            elif ts - self.last_cleanup_ts >= 180.0:  # every 3 trace-minutes
                self._cleanup(ts)
                self.last_cleanup_ts = ts


# ---------- File runners ----------
def iter_rows_csv(csv_path: str):
    with open(csv_path, "r", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            yield row


def run_csv(det: ScanDetector, csv_path: str):
    last_ts = None
    for i, row in enumerate(iter_rows_csv(csv_path), 1):
        try:
            raw = float(row["timestamp"])
            ts = raw / 1e9 if raw > 1e12 else raw
            last_ts = ts if last_ts is None else max(last_ts, ts)
        except Exception:
            pass
        det.handle_row(row, i)
    if last_ts is not None:
        det._cleanup(last_ts + det.attempt_timeout_s + 1)


def list_chunked_csvs(dir_path: str, pattern: str) -> List[str]:
    rx = re.compile(pattern)
    files = []
    for name in os.listdir(dir_path):
        m = rx.match(name)
        if m:
            try:
                idx = int(m.group(1))
            except ValueError:
                continue
            files.append((idx, os.path.join(dir_path, name)))
    files.sort(key=lambda x: x[0])
    return [p for _, p in files]


def run_dir(det: ScanDetector, dir_path: str, pattern: str):
    files = list_chunked_csvs(dir_path, pattern)
    if not files:
        print(f"[!] No files matched in {dir_path} with pattern '{pattern}'")
        return

    row_idx = 0
    global_last_ts = None

    for fp in files:
        print(f"[*] Processing file: {fp}")
        for row in iter_rows_csv(fp):
            try:
                raw = float(row["timestamp"])
                ts = raw / 1e9 if raw > 1e12 else raw
                global_last_ts = ts if global_last_ts is None else max(global_last_ts, ts)
            except Exception:
                pass

            row_idx += 1
            det.handle_row(row, row_idx)

        print(f"[*] Finished file: {fp}")

    if global_last_ts is not None:
        det._cleanup(global_last_ts + det.attempt_timeout_s + 1)


# ---------- NEW: helper to feed arbitrary rows one-by-one ----------
def run_rows(det: ScanDetector, rows: Iterable[Dict[str, str]]):
    """
    Feed an iterable of dict-rows (e.g., rows you choose manually) into ScanDetector.
    Equivalent to repeatedly calling handle_row, with proper final cleanup.
    """
    last_ts = None
    row_idx = 0

    for row in rows:
        row_idx += 1
        try:
            raw = float(row["timestamp"])
            ts = raw / 1e9 if raw > 1e12 else raw
            last_ts = ts if last_ts is None else max(last_ts, ts)
        except Exception:
            ts = None

        det.handle_row(row, row_idx)

    if last_ts is not None:
        det._cleanup(last_ts + det.attempt_timeout_s + 1)


# ---------- NEW: simple data_folder driver using handle_row ----------
def run_folder_with_handle_row(data_folder: str,
                               output_file: str,
                               scan_threshold: int = SCAN_THRESHOLD,
                               knock_threshold: int = KNOCK_THRESHOLD):
    """
    Simple helper that mimics your old 'process_row' style:

    - Creates a ScanDetector
    - Iterates over all CSVs in data_folder that match your naming pattern
    - Calls det.handle_row(row, idx) for each row
    """
    det = ScanDetector(
        out_path=output_file,
        append=False,
        attempt_timeout_s=ATTEMPT_TIMEOUT_S,
        window_expire_s=WINDOW_EXPIRE_S,
        recent_ttl_s=RECENT_TTL_S,
        suppress_s=SUPPRESS_S,
        scan_threshold=scan_threshold,
        knock_threshold=knock_threshold,
        debug_scanner=None,
        debug_flows_path=None,
    )

    try:
        row_idx = 0
        last_ts = None

        files = sorted(
            [
                f for f in os.listdir(data_folder)
                if f.startswith("chunk_") and f.endswith(".csv")
            ],
            key=lambda x: int("".join(filter(str.isdigit, x)))
        )

        for file_name in files:
            file_path = os.path.join(data_folder, file_name)
            print(f"Processing file: {file_path}")

            with open(file_path, mode="r", newline="") as csv_file:
                reader = csv.DictReader(csv_file)
                for row in reader:
                    row_idx += 1
                    try:
                        raw = float(row["timestamp"])
                        ts = raw / 1e9 if raw > 1e12 else raw
                        last_ts = ts if last_ts is None else max(last_ts, ts)
                    except Exception:
                        ts = None
                    det.handle_row(row, row_idx)

        if last_ts is not None:
            det._cleanup(last_ts + det.attempt_timeout_s + 1)

        print(f"Scanners saved to {output_file}")
    finally:
        det.close()


# ---------- CLI ----------
def main():
    ap = argparse.ArgumentParser(description="Zeek-like TCP scan detector for packet-by-packet CSV")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="Path to a single packet-by-packet CSV")
    src.add_argument("--dir", help="Directory containing chunked CSVs (e.g., chunk_1.csv, chunk_2.csv)")
    ap.add_argument("--pattern", default=DEFAULT_PATTERN,
                    help=f"Regex with a numeric capture group to sort files (default: {DEFAULT_PATTERN})")
    ap.add_argument("--out", required=True, help="Output CSV for detections")
    ap.add_argument("--append", action="store_true", help="Append to output CSV if it exists")
    ap.add_argument("--attempt-timeout", type=float, default=ATTEMPT_TIMEOUT_S)
    ap.add_argument("--window", type=float, default=WINDOW_EXPIRE_S)
    ap.add_argument("--recent-ttl", type=float, default=RECENT_TTL_S)
    ap.add_argument("--suppress", type=float, default=SUPPRESS_S)
    ap.add_argument("--scan-threshold", type=int, default=SCAN_THRESHOLD)
    ap.add_argument("--knock-threshold", type=int, default=KNOCK_THRESHOLD)

    # Debug options
    ap.add_argument("--debug-scanner", help="Scanner IP to dump full packet rows for when a scan is detected")
    ap.add_argument("--debug-flows", default=None,
                    help="CSV to write full packet rows that contributed to scan (used only with --debug-scanner)")

    args = ap.parse_args()

    det = ScanDetector(
        out_path=args.out,
        append=args.append,
        attempt_timeout_s=args.attempt_timeout,
        window_expire_s=args.window,
        recent_ttl_s=args.recent_ttl,
        suppress_s=args.suppress,
        scan_threshold=args.scan_threshold,
        knock_threshold=args.knock_threshold,
        debug_scanner=args.debug_scanner,
        debug_flows_path=args.debug_flows,
    )

    try:
        if args.csv:
            run_csv(det, args.csv)
        else:
            run_dir(det, args.dir, args.pattern)
    finally:
        det.close()


if __name__ == "__main__":
    # main()
    run_folder_with_handle_row("/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/chunks_latest_imc", "/home/stu024/MAWI/1216_trace/relabel/python/scan_detection/scan_detected_final_3min.csv")