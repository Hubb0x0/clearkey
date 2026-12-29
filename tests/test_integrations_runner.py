from clearkey.integrations import runner


def test_resolve_prefers_override(tmp_path):
    assert runner.resolve("nuclei", "C:/bin/nuclei.exe") == "C:/bin/nuclei.exe"


def test_resolve_none_when_absent(monkeypatch):
    monkeypatch.setattr(runner.shutil, "which", lambda n: None)
    assert runner.resolve("nuclei", None) is None


def test_run_tool_success(monkeypatch):
    class R:
        returncode = 0
        stdout = "OUT"
        stderr = ""
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **k: R())
    assert runner.run_tool(["x"], 5) == ("OUT", None)


def test_run_tool_missing_binary(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError()
    monkeypatch.setattr(runner.subprocess, "run", boom)
    out, err = runner.run_tool(["x"], 5)
    assert out == "" and err and "introuvable" in err.lower()


def test_run_tool_timeout(monkeypatch):
    import subprocess as sp

    def boom(*a, **k):
        raise sp.TimeoutExpired(cmd="x", timeout=5)
    monkeypatch.setattr(runner.subprocess, "run", boom)
    out, err = runner.run_tool(["x"], 5)
    assert out == "" and err and "timeout" in err.lower()


def test_split_args_posix_backslash():
    assert runner.split_args("-t a/b -e vp", windows=False) == ["-t", "a/b", "-e", "vp"]


def test_split_args_windows_keeps_backslashes():
    assert runner.split_args(r"-t C:\x\y -e vp", windows=True) == ["-t", r"C:\x\y", "-e", "vp"]


def test_split_args_windows_strips_quotes():
    assert runner.split_args('-e "vp"', windows=True) == ["-e", "vp"]
