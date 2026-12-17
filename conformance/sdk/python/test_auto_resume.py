"""sandboxd-authored: a sandbox created with auto_resume wakes when a command
reaches its paused envd (docs/compatibility.md#pause-and-resume).

Copied by conformance/run.py into the python-e2b suite as tests/sandboxd/."""

from e2b import Sandbox


def test_auto_resume_wakes_a_paused_sandbox_on_a_command():
    sandbox = Sandbox.create(timeout=120, lifecycle={"on_timeout": "pause", "auto_resume": True})
    try:
        assert sandbox.pause() is True
        assert Sandbox.get_info(sandbox.sandbox_id).state == "paused"
        assert sandbox.commands.run("echo woke").stdout.strip() == "woke"
        assert Sandbox.get_info(sandbox.sandbox_id).state == "running"
    finally:
        sandbox.kill()
