#!/usr/bin/env python3
"""Stands in for box in the other tests, so that every plain "box run" goes through a ready sandbox.
Put it on the PATH as "box", with the real one in BOX_REAL. BOX_USED names a file to count uses in."""
import os, subprocess, sys

real, args = os.environ["BOX_REAL"], sys.argv[1:]
WITH_VALUE = {"--policy", "--net", "--allow-net", "--block-net", "--dns", "--memory", "--disk", "--cpus", "--pids", "--allow", "--only-program"}
OWN_VALUE = {"-e", "-w", "--entrypoint", "--time"}
COLD = {"-t", "-it", "-d", "--name", "-p", "--join", "-v"}
if args[:1] == ["run"]:
    keep, i, cold = [], 1, False
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a in COLD:
            cold = True
            break
        if a in WITH_VALUE:
            keep += args[i:i + 2]
        elif a not in OWN_VALUE and a != "-i":
            keep.append(a)
        i += 2 if a in WITH_VALUE | OWN_VALUE else 1
    if not cold and i < len(args):
        r = subprocess.run([real, "ready", *keep, args[i]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            with open(os.environ["BOX_USED"], "a") as f:
                f.write("x\n")
os.execv(real, [real, *args])
