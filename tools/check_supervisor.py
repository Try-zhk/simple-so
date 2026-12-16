"""DEPRECATED -- do not run, do not wire into CI.

This used to test the launcher's supervisor: ``core_alive()`` reporting on
the diag JSON and ``respawn()`` re-execing the launcher when the core died,
suppressed by ``KSRT_SUPERVISE=0``.

That supervisor no longer exists. The Dec-10 launcher rewrite removed
``core_alive()``, ``respawn()`` and ``KSRT_SUPERVISE`` entirely; the main
loop now ends in ``signal.pause()`` (launcher/python/classic/app.py:1294) and nothing in
the launcher watches the core. The tunnel watcher that did survive
(``watch_host()``) watches the tunnel connector, not the core, so it is not
a replacement for this test either.

The file is kept (rather than deleted) so the history of what was tested
stays greppable. If supervision is wanted again it has to be re-added as a
product decision first -- reviving this test against a launcher that has no
supervisor would only re-create the rot it died of.

Run this file and it fails loudly on purpose, so a stale CI step or a
forgotten reference is noticed instead of silently passing.
"""
import sys

print("DEPRECATED: tools/check_supervisor.py tests a supervisor the "
      "Dec-10 launcher no longer has (no core_alive/respawn/KSRT_SUPERVISE; "
      "main() ends in signal.pause()). Nothing watches the core now; "
      "see launcher/python/classic/app.py:1294 and watch_host().", file=sys.stderr)
sys.exit(2)
