"""python312-arm64-uname-machine-is-aarch64-and-interpreter-is-3-12."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python312-arm64-uname-machine-is-aarch64-and-interpreter-is-3-12"
GROUP = "runtime-identity"
SERVICES = ["lambda"]

RUNTIME = "python3.12"
ARCH = "arm64"

# The handler runs the uname binary itself and also reads the kernel field through the syscall,
# so a target that only fakes one of the two disagrees with itself.
_SOURCE = """\
import os
import subprocess
import sys


def handler(event, context):
    proc = subprocess.run(["uname", "-m"], capture_output=True, text=True, timeout=10)
    return {
        "uname_rc": proc.returncode,
        "uname_out": proc.stdout.strip(),
        "uname_err": proc.stderr.strip(),
        "syscall_machine": os.uname().machine,
        "major_minor": list(sys.version_info[:2]),
        "execution_env": os.environ.get("AWS_EXECUTION_ENV"),
    }
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("probe.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    """A role Lambda may assume that grants nothing: the handler calls no AWS API."""
    name = ctx.unique_name("sim2real-behav-uname-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Message") != _ROLE_PENDING or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A python3.12 function on arm64 runs where `uname -m` prints aarch64, the uname syscall agrees,
    and the interpreter is 3.12 with AWS_EXECUTION_ENV naming the runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-py312arm-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime=RUNTIME, Handler="probe.handler", Role=role_arn,
        Code={"ZipFile": _package(_SOURCE)}, Architectures=[ARCH], MemorySize=256, Timeout=30,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    cfg = lam.get_function_configuration(FunctionName=fn)
    assert (cfg["Runtime"], cfg["Architectures"]) == (RUNTIME, [ARCH]), (
        f"configuration reads back Runtime={cfg['Runtime']!r} Architectures={cfg['Architectures']!r}"
    )

    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} FunctionError={resp.get('FunctionError')!r}: {raw!r}"
    )
    got = json.loads(raw)

    assert (got["uname_rc"], got["uname_out"], got["uname_err"]) == (0, "aarch64", ""), (
        f"`uname -m` in the function exited {got['uname_rc']!r} printing {got['uname_out']!r} "
        f"(stderr {got['uname_err']!r}), expected aarch64"
    )
    assert got["syscall_machine"] == got["uname_out"], (
        f"os.uname().machine is {got['syscall_machine']!r} while the uname binary printed "
        f"{got['uname_out']!r}"
    )
    assert got["major_minor"] == [3, 12], f"sys.version_info[:2] was {got['major_minor']!r}"
    assert got["execution_env"] == "AWS_Lambda_python3.12", (
        f"AWS_EXECUTION_ENV was {got['execution_env']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
