#!/usr/bin/env python3
import subprocess
import time
import psutil
import os
import signal
import sys


TARGET_CMD = ["python", "v5_train_label_imc.py"]

MAX_USED_PERCENT = 98   # 内存使用率超过 98% 就杀
INTERVAL = 2            # 每 2 秒检查一次


def main():
    print("Starting:", " ".join(TARGET_CMD))

    # 用独立进程组运行，方便整体 kill
    proc = subprocess.Popen(
        TARGET_CMD,
        preexec_fn=os.setsid
    )

    try:
        while True:
            # 如果程序已经结束，则退出监控
            ret = proc.poll()
            if ret is not None:
                print(f"Program exited with code {ret}")
                break

            mem = psutil.virtual_memory()
            used_percent = mem.percent

            print(f"[watchdog] Memory used: {used_percent:.1f}%")

            if used_percent >= MAX_USED_PERCENT:
                print(f"[watchdog] Memory usage >= {MAX_USED_PERCENT}%, killing process...")
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                break

            time.sleep(INTERVAL)

    except KeyboardInterrupt:
        print("User interrupted, killing process...")
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)


if __name__ == "__main__":
    main()
