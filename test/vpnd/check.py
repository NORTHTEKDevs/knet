# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""What the tests of this folder share: checks that are counted, and tests that run side by side."""
import sys
import threading
import time
import traceback

_lock = threading.Lock()
_started = time.monotonic()
passed = 0
failed = []


def check(ok, what, *more):
    """Notes whether something is as it should be."""
    global passed
    with _lock:
        if ok:
            passed += 1
            print(f"  ok    {what}", flush=True)
        else:
            failed.append(what)
            print(f"  FAIL  {what}", *more, flush=True)
    return bool(ok)


def near(value, wanted, share=0.0, plus=0.0):
    """Whether a number is where it is expected, give or take a share of it and a bit more."""
    return value is not None and abs(value - wanted) <= wanted * share + plus


def together(*tests):
    """Runs tests at the same time, each in a thread of its own."""

    def one(test):
        try:
            test()
        except BaseException:
            check(False, f"{test.__name__} ran to its end", "\n" + traceback.format_exc())

    threads = [threading.Thread(target=one, args=(test,), name=test.__name__) for test in tests]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def finish(name):
    """Says how it went, and ends with 0 only if every check passed and there were any."""
    print(f"{name}: {passed} passed, {len(failed)} failed, {time.monotonic() - _started:.1f} s")
    for what in failed:
        print(f"  failed: {what}")
    sys.stdout.flush()
    sys.exit(1 if failed or not passed else 0)
