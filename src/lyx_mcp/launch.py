from __future__ import annotations

import ctypes
import os
import select
import signal
import sys


def _linux_parent_death_signal() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG) failed")


def _start_kqueue_watchdog(parent_pid: int) -> None:
    """Kill this process group when the MCP server exits (macOS has no PR_SET_PDEATHSIG).

    The watchdog is forked before exec, so this process's PID later belongs to LyX.
    It exits on its own when LyX exits first.
    """
    if sys.platform != "darwin":  # also lets mypy skip the kqueue code on Linux
        raise RuntimeError("kqueue is only available on macOS")
    lyx_pid = os.getpid()
    ready_read, ready_write = os.pipe()
    if os.fork() != 0:
        os.close(ready_write)
        ready = os.read(ready_read, 1)
        os.close(ready_read)
        if not ready:
            raise RuntimeError("could not watch the MCP server process")
        return
    try:
        os.close(ready_read)
        # Runtime.close() signals the whole group. Stay alive until LyX is gone, so that
        # the group is still killed if the server dies while LyX is hung in shutdown.
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(number, signal.SIG_IGN)
        queue = select.kqueue()
        events = [
            select.kevent(pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD, select.KQ_NOTE_EXIT)
            for pid in (parent_pid, lyx_pid)
        ]
        queue.control(events, 0)
        os.write(ready_write, b"1")
        os.close(ready_write)
        exited = {event.ident for event in queue.control(None, 2)}
        if parent_pid in exited:
            os.killpg(os.getpgrp(), signal.SIGKILL)
    finally:
        os._exit(0)


def main() -> None:
    parent_pid = int(sys.argv[1])
    binary = sys.argv[2]
    if sys.platform == "linux":
        _linux_parent_death_signal()
    elif sys.platform == "darwin":
        _start_kqueue_watchdog(parent_pid)
    else:
        raise RuntimeError(f"unsupported platform: {sys.platform}")
    if os.getppid() != parent_pid:
        raise RuntimeError("MCP server exited before LyX started")
    os.execvpe(binary, sys.argv[2:], os.environ)


if __name__ == "__main__":
    main()
