"""update-function-code-replaces-the-whole-package-at-runtime."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-replaces-the-whole-package-at-runtime"
GROUP = "update-function-code"
SERVICES = ["lambda"]

# The handler reports which package it came from and what the task root holds.
_ENTRY = """import os

def handler(event, context):
    root = os.environ["LAMBDA_TASK_ROOT"]
    names = sorted(os.listdir(root))
    found = {}
    for n in names:
        p = os.path.join(root, n)
        if os.path.isfile(p) and n.endswith(".txt"):
            with open(p) as fh:
                found[n] = fh.read()
    return {"build": "%s", "files": names, "texts": found}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _cleanup(fn, *gone_codes: str):
    """Run ``fn`` at teardown; only the listed not-found codes are taken as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _purge_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three successive reads miss it; raise when it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} reappeared for {budget_s}s")
            time.sleep(2)


def _bundle(build: str, extra: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", _ENTRY % build)
        for name, text in extra.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _sha(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _wait_updated(lam, name: str) -> dict:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return lam.get_function_configuration(FunctionName=name)


def _call(lam, name: str) -> dict:
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    assert out.get("FunctionError") is None, (
        f"invoke reported {out.get('FunctionError')!r}: {out['Payload'].read()!r}"
    )
    return json.loads(out["Payload"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode swaps the whole deployment package: files only the old zip held vanish
    from the task root, and the code hash and size describe exactly the new zip.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionCode.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ufcwhole-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    first = _bundle("one", {"settings.txt": "colour=blue", "legacy.txt": "only in the first"})
    second = _bundle("two", {"settings.txt": "colour=green", "fresh.txt": "only in the second"})
    assert _sha(first) != _sha(second), "the two packages must differ for the swap to be visible"

    fn = ctx.unique_name("sim2real-ufcwhole-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="entry.handler", Role=role_arn,
                Code={"ZipFile": first}, Timeout=10, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    before = _call(lam, fn)
    assert before == {
        "build": "one",
        "files": ["entry.py", "legacy.txt", "settings.txt"],
        "texts": {"legacy.txt": "only in the first", "settings.txt": "colour=blue"},
    }, f"the first package ran as {before!r}"

    lam.update_function_code(FunctionName=fn, ZipFile=second)
    conf = _wait_updated(lam, fn)
    assert conf["LastUpdateStatus"] == "Successful", (
        f"the code update ended {conf['LastUpdateStatus']!r}: {conf.get('LastUpdateStatusReason')!r}"
    )
    assert conf["CodeSha256"] == _sha(second), (
        f"CodeSha256 after the update is {conf['CodeSha256']!r}, the new zip hashes to "
        f"{_sha(second)!r} and the old one to {_sha(first)!r}"
    )
    assert conf["CodeSize"] == len(second), (
        f"CodeSize after the update is {conf['CodeSize']!r}, the new zip is {len(second)} bytes"
    )

    after = _call(lam, fn)
    assert after == {
        "build": "two",
        "files": ["entry.py", "fresh.txt", "settings.txt"],
        "texts": {"fresh.txt": "only in the second", "settings.txt": "colour=green"},
    }, f"after the update the task root served {after!r}; legacy.txt must be gone"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
