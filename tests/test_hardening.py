"""The runner reaches only a loopback emulator, signs only with an emulator's keys, and keeps
no ambient AWS identity."""

import argparse
import os
import subprocess
import sys
import textwrap

import pytest

from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.cli import InputError, add_target_arguments, context_factory, main

NOT_LOOPBACK = (
    "https://52.94.236.248",
    "http://169.254.169.254",
    "http://10.0.0.5:4566",
    "https://emulator.example.com:4566",
)


def _args(*argv: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    add_target_arguments(parser)
    return parser.parse_args(list(argv))


@pytest.fixture
def _restore_aws_env(monkeypatch):
    """Lets ``context_factory`` rewrite the AWS environment without leaking into other tests."""
    for name in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED"):
        monkeypatch.setenv(name, "unset-by-test")


@pytest.mark.parametrize("endpoint", NOT_LOOPBACK)
def test_the_cli_refuses_a_non_loopback_endpoint_before_reading_keys(endpoint, _restore_aws_env):
    with pytest.raises(InputError, match="loopback"):
        context_factory(_args("--endpoint", endpoint, "--auth", "off"))


def test_ambient_aws_credentials_are_cleared_for_the_test(monkeypatch, tmp_path):
    ambient = {
        "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
        "AWS_SECRET_ACCESS_KEY": "x",
        "AWS_SESSION_TOKEN": "t",
        "AWS_PROFILE": "prod",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.2/creds",
        "AWS_BEARER_TOKEN_BEDROCK": "b",
        "HTTPS_PROXY": "http://proxy.example:3128",
    }
    for name, value in ambient.items():
        monkeypatch.setenv(name, value)
    check = tmp_path / "svc" / "check_env.py"
    check.parent.mkdir()
    check.write_text(
        textwrap.dedent(
            f"""
            import os

            def run(ctx):
                assert not set({sorted(ambient)!r}) & set(os.environ)
                assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
                assert os.environ["AWS_CONFIG_FILE"] == os.devnull
                assert os.environ["AWS_EC2_METADATA_DISABLED"] == "true"
            """
        )
    )
    assert main(["run", str(check), "--endpoint", "http://127.0.0.1:9", "--auth", "off"]) == 0
    assert os.environ["AWS_PROFILE"] == "prod"  # restored after the run


def test_python_dash_o_is_refused(tmp_path):
    check = tmp_path / "check_example.py"
    check.write_text(
        textwrap.dedent(
            """
            CHECK = "example"
            GROUP = "grp"

            def run(ctx):
                assert False
            """
        )
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONOPTIMIZE"}
    cmd = [sys.executable, "-O", "-m", "fidelity_tests_runner", "run", str(check)]
    cmd += ["--endpoint", "http://127.0.0.1:9", "--auth", "off"]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env)
    assert done.returncode == 2, done.stdout + done.stderr
    assert "assertions stripped" in done.stderr


def test_a_refused_host_is_not_swallowed_by_a_tests_except_exception():
    """A refusal is a ``BaseException``: a test's broad handler cannot turn it into a pass."""
    from fidelity_tests_runner import run_check
    from fidelity_tests_runner.target import NonLocalHostRefused, require_local_host
    from fidelity_tests_runner.verdicts import FAULT_HOST

    endpoint = "http://127.0.0.1:9"

    def check(ctx):
        try:
            require_local_host("emulator.example.com", endpoint)
        except Exception:  # what a test's retry loop does
            pass

    assert not issubclass(NonLocalHostRefused, Exception)
    result = run_check(lambda: Context(endpoint, creds=FIXED_CREDS), "c", "g", check, timeout_s=5)
    assert result.verdict == "error" and result.runner_fault == FAULT_HOST
