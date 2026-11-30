"""add-permission-oversized-source-arn-request-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-oversized-source-arn-request-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'echo': event}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_PREFIX = "arn:aws:s3:::"


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(undo, gone_code):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return go


def _clear_log_group(logs, name):
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + 40
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _drop(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing")
            time.sleep(2)


def _own_role(ctx, iam):
    name = ctx.unique_name("sim2real-perm-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _own_function(ctx, lam, logs, role_arn):
    name = ctx.unique_name("sim2real-perm-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip_bytes()
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": code},
                                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role IAM has just created may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20)
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


def _statements(lam, fn):
    return {s["Sid"]: s for s in json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission stores a 4000-character SourceArn as the statement's ArnLike condition, but a
    10000-character one exceeds the 5120-byte request bound and is refused, adding no statement.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = _own_function(ctx, lam, logs, _own_role(ctx, iam))

    modest = _PREFIX + "b" * (4000 - len(_PREFIX))
    lam.add_permission(FunctionName=fn, StatementId="fits-request", Action="lambda:InvokeFunction",
                       Principal="s3.amazonaws.com", SourceArn=modest, SourceAccount=ctx.account)
    kept = _statements(lam, fn)
    assert set(kept) == {"fits-request"}, f"policy statement ids are {sorted(kept)!r}"
    stored = kept["fits-request"].get("Condition", {}).get("ArnLike", {}).get("AWS:SourceArn", "")
    assert stored == modest, (
        f"ArnLike AWS:SourceArn is not the 4000-character SourceArn sent; stored length {len(stored)}"
    )

    oversized = _PREFIX + "b" * (10000 - len(_PREFIX))
    assert len(oversized) == 10000, f"built a {len(oversized)}-character SourceArn"
    code, msg = _refusal(lambda: lam.add_permission(
        FunctionName=fn, StatementId="exceeds-request", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=oversized, SourceAccount=ctx.account))
    assert (code, msg) == (
        "RequestEntityTooLargeException",
        "Request must be smaller than 5120 bytes for the AddPermission operation",
    ), f"a 10000-character SourceArn drew {code!r}: {msg[:200]!r}"

    after = _statements(lam, fn)
    assert set(after) == {"fits-request"}, f"after the refusal the statement ids are {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
