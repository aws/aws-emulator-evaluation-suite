"""snapstart-after-restore-hook-past-ten-seconds-invoke-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapstart-after-restore-hook-past-ten-seconds-invoke-rejected"
GROUP = "snapstart"
SERVICES = ["lambda"]

# The hook length comes from the environment so the slow and the quick function share one source.
_SOURCE = '''
import os
import time

from snapshot_restore_py import register_after_restore

_RESTORED = {"hook_finished": False}


@register_after_restore
def _settle_after_resume():
    time.sleep(float(os.environ["HOOK_PAUSE_SECONDS"]))
    _RESTORED["hook_finished"] = True


def handler(event, context):
    return {"hook_finished": _RESTORED["hook_finished"], "ticket": event.get("ticket")}
'''

_LIMIT_MESSAGE = "Lambda couldn't restore the snapshot within the timeout limit."


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _wait_budget(ctx: Any, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(15.0, min(cap_s, left - 45.0))


def _until(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {seen!r}")
        time.sleep(2)


def _execution_role(ctx: Any) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-snaprestore-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _snapstart_function(ctx: Any, lam, logs, role_arn: str, pause_s: int) -> str:
    name = ctx.unique_name("sim2real-snaprestore-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _archive()}, MemorySize=256, Timeout=30,
                SnapStart={"ApplyOn": "PublishedVersions"},
                Environment={"Variables": {"HOOK_PAUSE_SECONDS": str(pause_s)}},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    return name


def _publish(ctx: Any, lam, name: str) -> str:
    _until(lambda: lam.get_function_configuration(FunctionName=name),
           lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") != "InProgress",
           _wait_budget(ctx, 120.0), f"{name} Active")
    return lam.publish_version(FunctionName=name)["Version"]


def _invoke(lam, name: str, version: str, ticket: str):
    return lam.invoke(FunctionName=name, Qualifier=version,
                      Payload=json.dumps({"ticket": ticket}).encode())


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx: Any) -> None:
    """Invoke of a SnapStart version whose after-restore hook outlasts the 10 s restore limit is
    refused with SnapStartTimeoutException (408); a twin version with a quick hook answers normally.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/snapstart-troubleshooting.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx)

    quick = _snapstart_function(ctx, lam, logs, role_arn, 0)
    slow = _snapstart_function(ctx, lam, logs, role_arn, 14)
    quick_version = _publish(ctx, lam, quick)
    slow_version = _publish(ctx, lam, slow)
    budget = _wait_budget(ctx, 400.0)
    for name, version in ((quick, quick_version), (slow, slow_version)):
        conf = _until(lambda n=name, v=version: lam.get_function_configuration(FunctionName=n, Qualifier=v),
                      lambda c: c.get("State") in ("Active", "Failed"), budget,
                      f"{name}:{version} leaves Pending")
        assert conf["State"] == "Active", (
            f"version {version} ended {conf['State']!r}: {conf.get('StateReason')!r}")
        assert conf["SnapStart"]["OptimizationStatus"] == "On", (
            f"version {version} SnapStart {conf['SnapStart']!r}")

    control = _invoke(lam, quick, quick_version, "first")
    body = json.loads(control["Payload"].read())
    assert control["StatusCode"] == 200 and "FunctionError" not in control, (
        f"quick-hook version answered {control['StatusCode']} {control.get('FunctionError')!r}: {body!r}")
    assert body == {"hook_finished": True, "ticket": "first"}, (
        f"the restored quick version should report its finished hook and echo the ticket, got {body!r}")

    try:
        refused = _invoke(lam, slow, slow_version, "second")
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError(
            f"a restore whose hook runs 14 s was served: {refused['StatusCode']} "
            f"{refused['Payload'].read()!r}")
    assert (err["Code"], err["Message"]) == ("SnapStartTimeoutException", _LIMIT_MESSAGE), (
        f"expected SnapStartTimeoutException with {_LIMIT_MESSAGE!r}, got {err!r}")
    assert status == 408, f"SnapStartTimeoutException should be HTTP 408, got {status}"

    slow_conf = lam.get_function_configuration(FunctionName=slow, Qualifier=slow_version)
    assert slow_conf["State"] == "Active", (
        f"a refused restore should leave the version Active, got {slow_conf['State']!r}")

    again = _invoke(lam, quick, quick_version, "third")
    again_body = json.loads(again["Payload"].read())
    assert again["StatusCode"] == 200 and again_body == {"hook_finished": True, "ticket": "third"}, (
        f"the quick version should keep answering after the refusal, got "
        f"{again['StatusCode']} {again_body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
