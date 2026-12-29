"""Keyboard spies: a known reader whose file was replaced by an update is still a known reader (2.9.12)."""
import os

import _harness as h

R = h.Results("Keyboard readers")
a = h.load("dukiwi_shield_audit.py", "dukiwi_shield_audit_under_test")

system = next((p for p in ("/usr/lib/systemd/systemd-logind", "/usr/bin/env", "/bin/sh") if os.path.isfile(p)), "")
R.check("known reader at a system location", a.known_reader("systemd-logind", "/usr/lib/systemd/systemd-logind"))
if system and os.stat(system).st_uid == 0:
    R.check("file replaced by an update while running (\"(deleted)\", put back by root): still a known reader",
            a.known_reader("systemd-logind", system + " (deleted)"))
else:
    R.skip("file replaced by an update while running", "no root-owned system program found")
R.check("deleted and not put back: reported", not a.known_reader("systemd-logind", "/usr/lib/systemd/gone-xyz (deleted)"))
mine = os.path.join(h.home_tmpdir("kbd"), "systemd-logind")
open(mine, "w").write("#!/bin/sh\n")
R.check("same name in a home folder: reported, running or deleted",
        not a.known_reader("systemd-logind", mine) and not a.known_reader("systemd-logind", mine + " (deleted)"))
saved = a.SYSTEM_EXE_PREFIXES
a.SYSTEM_EXE_PREFIXES = saved + (os.path.dirname(mine) + "/",)
R.check("a file that is not root's does not count as put back by an update", not a.replaced_by_update(mine)
        and not a.known_reader("systemd-logind", mine + " (deleted)"))
a.SYSTEM_EXE_PREFIXES = saved
R.check("unknown program at a system location: reported", not a.known_reader("evil-reader", "/usr/bin/env"))
R.done()
