"""invoke-snapstart-after-restore-hook-that-raises-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-snapstart-after-restore-hook-that-raises-is-rejected"
GROUP = "snapstart"
SERVICES = ["lambda"]

_EXPECTED = ("Runtime restore hook has encountered an error during the execution. "
             "Please see your CloudWatch logs for more detail")

_SOURCE = '''
import os
from snapshot_restore_py import register_after_restore

_RESUMED = []


@register_after_restore
def _on_resume():
    if os.environ.get("RESUME_MODE") == "raise":
        raise ValueError("resume refused by configuration")
    _RESUMED.append(1)


def handler(event, context):
    return {"resumed": len(_RESUMED), "echo": event.get("token")}
'''


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoking a SnapStart version whose after-restore hook raises is refused with
    SnapStartException, while the same code published with a passing hook resumes and serves.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/snapstart-runtime-hooks-python.html
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-resume-")
    _make_function(ctx, lam, fn, mode="raise")

    broken = lam.publish_version(FunctionName=fn)["Version"]
    _settled(ctx, lam, fn, broken)
    code, msg = _refusal(lambda: lam.invoke(FunctionName=fn, Qualifier=broken,
                                            Payload=json.dumps({"token": "a"}).encode()))
    assert (code, msg) == ("SnapStartException", _EXPECTED), (
        f"invoking version {broken} whose hook raises answered {code!r}: {msg!r}")

    lam.update_function_configuration(FunctionName=fn, Environment={
        "Variables": {"RESUME_MODE": "pass"}})
    _poll(lambda: lam.get_function_configuration(FunctionName=fn),
          lambda c: c.get("LastUpdateStatus") in ("Successful", "Failed"), 120,
          "the configuration update settles")
    fixed = lam.publish_version(FunctionName=fn)["Version"]
    _settled(ctx, lam, fn, fixed)
    resp = lam.invoke(FunctionName=fn, Qualifier=fixed, Payload=json.dumps({"token": "b"}).encode())
    body = json.loads(resp["Payload"].read())
    assert resp.get("FunctionError") is None and body == {"resumed": 1, "echo": "b"}, (
        f"version {fixed} with a passing hook answered {resp.get('FunctionError')!r}: {body!r}")
    assert resp["ExecutedVersion"] == fixed, f"executed {resp['ExecutedVersion']!r}, not {fixed!r}"

    again = _refusal(lambda: lam.invoke(FunctionName=fn, Qualifier=broken, Payload=b"{}"))
    assert again == ("SnapStartException", _EXPECTED), (
        f"version {broken} recovered after a sibling version was fixed: {again!r}")


def _make_function(ctx, lam, fn: str, mode: str) -> None:
    """A python SnapStart function on a role with no permissions, so it writes no logs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-resume-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    args = dict(FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=256,
                SnapStart={"ApplyOn": "PublishedVersions"},
                Environment={"Variables": {"RESUME_MODE": mode}}, Tags={"sim2real": CHECK})
    for attempt in range(10):
        try:
            lam.create_function(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidParameterValueException" or (
                    "assumed" not in err.get("Message", "")):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _poll(lambda: lam.get_function_configuration(FunctionName=fn),
          lambda c: c.get("State") in ("Active", "Failed"), 120, f"function {fn} settles")


def _settled(ctx, lam, fn: str, version: str) -> None:
    """Wait out the snapshot of ``version``; it must end Active with SnapStart on."""
    conf = _poll(lambda: lam.get_function_configuration(FunctionName=fn, Qualifier=version),
                 lambda c: c.get("State") in ("Active", "Failed"), _budget(ctx, 600),
                 f"version {version} leaves Pending")
    assert (conf["State"], conf["SnapStart"]["OptimizationStatus"]) == ("Active", "On"), (
        f"version {version} settled {conf['State']!r} {conf.get('StateReason')!r} "
        f"{conf.get('SnapStart')!r}")


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call()`` raises; an unexpected success raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the invoke to be refused, it answered {out.get('StatusCode')!r}"
                         f" {out.get('FunctionError')!r}")


def _budget(ctx, cap: float) -> float:
    """``cap`` seconds, held under what the check has left and never below a 30 s floor."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 90.0))


def _poll(probe, done, timeout_s: float, what: str):
    """``probe()`` until ``done(result)``; raises naming ``what`` and the last result."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s:.0f}s until {what}; last={last!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
