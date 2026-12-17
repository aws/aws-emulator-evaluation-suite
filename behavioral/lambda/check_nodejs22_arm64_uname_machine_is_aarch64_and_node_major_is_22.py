"""nodejs22-arm64-uname-machine-is-aarch64-and-node-major-is-22."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs22-arm64-uname-machine-is-aarch64-and-node-major-is-22"
GROUP = "runtime-identity"
SERVICES = ["lambda"]

RUNTIME = "nodejs22.x"
ARCH = "arm64"

# The handler runs the uname binary itself and also asks Node for the kernel machine name, so a
# target that only fakes one of the two disagrees with itself.
_SOURCE = """\
const { spawnSync } = require("node:child_process");
const os = require("node:os");

exports.handler = async () => {
  const proc = spawnSync("uname", ["-m"], { encoding: "utf8", timeout: 10000 });
  return {
    uname_rc: proc.status,
    uname_out: (proc.stdout || "").trim(),
    uname_err: proc.error ? String(proc.error) : (proc.stderr || "").trim(),
    os_machine: os.machine(),
    node_major: process.versions.node.split(".")[0],
    process_arch: process.arch,
    execution_env: process.env.AWS_EXECUTION_ENV ?? null,
  };
};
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
        zf.writestr("probe.js", source)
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
    """A nodejs22.x function on arm64 runs where `uname -m` prints aarch64, os.machine() agrees,
    process.arch is arm64 and Node is major 22 with AWS_EXECUTION_ENV naming the runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-nodejs.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-node22arm-")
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
    assert got["os_machine"] == got["uname_out"], (
        f"os.machine() is {got['os_machine']!r} while the uname binary printed {got['uname_out']!r}"
    )
    assert got["process_arch"] == "arm64", f"process.arch was {got['process_arch']!r}"
    assert got["node_major"] == "22", f"process.versions.node major was {got['node_major']!r}"
    assert got["execution_env"] == "AWS_Lambda_nodejs22.x", (
        f"AWS_EXECUTION_ENV was {got['execution_env']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
