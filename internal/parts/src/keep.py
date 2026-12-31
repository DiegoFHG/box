# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 DiegoFHG
"""Runs one Python file after another in the same interpreter, so that variables stay. It is started by box
inside a session: file 3 says what to run next, and file 4 takes the exit code."""


def box():
    import builtins, io, json, linecache, os, signal, sys, traceback, types

    orders, answers = os.fdopen(3, "rb"), os.fdopen(4, "wb", 0)
    for f in (3, 4):
        os.set_inheritable(f, False)
    main = types.ModuleType("__main__")
    main.__builtins__ = builtins
    sys.modules["__main__"] = main
    first_path, running, runs = sys.path[0], False, 0

    def interrupt(*_):
        if running:
            raise KeyboardInterrupt

    for line in iter(orders.readline, b""):
        order = json.loads(line)
        code, name, runs = 0, order["file"], runs + 1
        signal.signal(signal.SIGINT, interrupt)
        try:
            running = True
            for e in order["env"] or ():
                k, _, v = e.partition("=")
                os.environ[k] = v
            sys.stdin = io.TextIOWrapper(open(0, "rb", closefd=False), encoding="utf-8", errors="surrogateescape")
            sys.argv = [name] + (order["args"] or [])
            path = os.path.dirname(os.path.abspath(name))
            if sys.path and sys.path[0] == first_path:
                sys.path[0] = path
            elif path not in sys.path:
                sys.path.insert(0, path)
            first_path = path
            main.__file__ = os.path.abspath(name)
            with open(name, "rb") as f:
                text = f.read()
            # Functions from earlier runs keep their own lines in error messages.
            shown = name if runs == 1 else "%s (run %d)" % (name, runs)
            lines = text.decode("utf-8", "replace").splitlines(True)
            linecache.cache[shown] = (len(text), None, lines, shown)
            exec(compile(text, shown, "exec", dont_inherit=True), main.__dict__)
        except SystemExit as e:
            if isinstance(e.code, int):
                code = e.code & 255
            elif e.code is not None:
                print(e.code, file=sys.stderr)
                code = 1
        except BaseException as e:
            running = False
            tb = e.__traceback__
            while tb and tb.tb_frame.f_code is here:
                tb = tb.tb_next
            code = 130 if isinstance(e, KeyboardInterrupt) else 1
            try:
                traceback.print_exception(type(e), e.with_traceback(tb), tb)
            except BaseException:
                pass
            e = tb = None
        running = False
        for f in (sys.stdout, sys.stderr):
            try:
                f.flush()
            except BaseException:
                pass
        answers.write(b"%d\n" % code)


here = box.__code__
box()
