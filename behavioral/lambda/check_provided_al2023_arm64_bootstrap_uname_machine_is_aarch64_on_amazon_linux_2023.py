"""provided-al2023-arm64-bootstrap-uname-machine-is-aarch64-on-amazon-linux-2023."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "provided-al2023-arm64-bootstrap-uname-machine-is-aarch64-on-amazon-linux-2023"
GROUP = "runtime-identity"
SERVICES = ["lambda"]

RUNTIME = "provided.al2023"
ARCH = "arm64"

# A shell bootstrap that serves the Runtime API with curl and answers each event with what
# `uname -m` and /etc/os-release report inside the execution environment.
_BOOTSTRAP = r"""#!/bin/sh
set -u
API="http://${AWS_LAMBDA_RUNTIME_API}/2018-06-01/runtime/invocation"
while true; do
  curl -sS -D /tmp/next-headers -o /tmp/next-body "$API/next"
  RID=$(grep -i '^lambda-runtime-aws-request-id:' /tmp/next-headers | tr -d '\r' | sed 's/^[^:]*: *//')
  MACHINE=$(uname -m 2>/tmp/uname-err)
  RC=$?
  ERR=$(tr -d '"\\' < /tmp/uname-err)
  OS_ID=$(. /etc/os-release && echo "$ID")
  OS_VERSION=$(. /etc/os-release && echo "$VERSION_ID")
  printf '{"uname_rc":%s,"uname_out":"%s","uname_err":"%s","os_id":"%s","os_version":"%s","execution_env":"%s"}' \
    "$RC" "$MACHINE" "$ERR" "$OS_ID" "$OS_VERSION" "${AWS_EXECUTION_ENV-unset}" > /tmp/reply
  curl -sS -o /dev/null -X POST --data-binary @/tmp/reply "$API/$RID/response"
done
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


def _package(bootstrap: str) -> bytes:
    """A zip whose only entry is an executable ``bootstrap``."""
    entry = zipfile.ZipInfo("bootstrap")
    entry.external_attr = 0o100755 << 16
    entry.compress_type = zipfile.ZIP_DEFLATED
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(entry, bootstrap)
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
    """A provided.al2023 function on arm64 runs a bootstrap where `uname -m` prints aarch64 and
    /etc/os-release names Amazon Linux 2023, with AWS_EXECUTION_ENV naming the OS-only runtime.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/foundation-arch.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/runtimes-provided.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/runtimes-api.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _execution_role(ctx, iam)
    fn = ctx.unique_name("sim2real-behav-al2023arm-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(
        lam, FunctionName=fn, Runtime=RUNTIME, Handler="unused.handler", Role=role_arn,
        Code={"ZipFile": _package(_BOOTSTRAP)}, Architectures=[ARCH], MemorySize=128, Timeout=30,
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
    assert (got["os_id"], got["os_version"]) == ("amzn", "2023"), (
        f"/etc/os-release reports ID={got['os_id']!r} VERSION_ID={got['os_version']!r}"
    )
    assert got["execution_env"] == "AWS_Lambda_provided.al2023", (
        f"AWS_EXECUTION_ENV was {got['execution_env']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
