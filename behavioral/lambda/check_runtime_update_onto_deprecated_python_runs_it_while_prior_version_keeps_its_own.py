"""runtime-update-onto-deprecated-python-runs-it-while-prior-version-keeps-its-own."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-update-onto-deprecated-python-runs-it-while-prior-version-keeps-its-own"
GROUP = "runtime-lifecycle"
SERVICES = ["lambda"]

_CURRENT = "python3.13"
# Deprecated, with function updates not yet blocked.
# eol-subject: moving a function onto a deprecated runtime is the behaviour under test
_DEPRECATED = "python3.10"

_HANDLER = """
import os
import sys


def main(event, context):
    print("runtime-probe " + str(event.get("token")))
    return {
        "token": event.get("token"),
        "py": "%d.%d" % sys.version_info[:2],
        "env": os.environ.get("AWS_EXECUTION_ENV"),
    }
"""


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete the group until it stays absent for three reads; raise if it never settles."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name} was recreated for {budget_s}s after deletes")
            time.sleep(2.0)


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("probe.py", _HANDLER)
    return out.getvalue()


def _role(ctx, iam, fn: str) -> str:
    """An execution role whose inline policy reaches only the function's log group."""
    name = ctx.unique_name("sim2real-rtupd-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    part = arn.split(":")[1]
    log_arn = f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [log_arn, f"{log_arn}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="logs-own", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="logs-own"),
        "NoSuchEntity"))
    return arn


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return max(10.0, min(cap, left - 60.0))


def _until(ctx, read, done, what: str) -> dict:
    """Poll ``read()`` until ``done`` holds; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, 180.0)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"never reached {what}; last read {value!r}")
        time.sleep(1.0)


def _call(lam, fn: str, token: str, qualifier: str | None = None) -> dict:
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode(), **extra)
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"Invoke {qualifier or '$LATEST'} answered {resp['StatusCode']!r} "
        f"{resp.get('FunctionError')!r}: {raw[:300]!r}")
    return json.loads(raw)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration may move $LATEST onto a deprecated runtime whose updates are not
    blocked: the next invoke runs that interpreter, while a version published earlier keeps its own.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-rtupd-fn-")
    role_arn = _role(ctx, iam, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime=_CURRENT, Role=role_arn, Handler="probe.main",
                Code={"ZipFile": _zip()}, MemorySize=128, Timeout=10,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role created moments ago is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    active = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                    lambda c: c.get("State") in ("Active", "Failed"), "a settled State")
    assert active["State"] == "Active", f"the function settled in {active['State']!r}"

    before = _call(lam, fn, "before")
    assert before == {"token": "before", "py": "3.13", "env": f"AWS_Lambda_{_CURRENT}"}, (
        f"$LATEST on {_CURRENT} answered {before!r}")
    frozen = lam.publish_version(FunctionName=fn)["Version"]
    assert frozen.isdigit(), f"PublishVersion returned Version {frozen!r}"

    updated = lam.update_function_configuration(FunctionName=fn, Runtime=_DEPRECATED)
    assert updated["Runtime"] == _DEPRECATED, (
        f"UpdateFunctionConfiguration echoed Runtime {updated['Runtime']!r}")
    settled = _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                     lambda c: c.get("LastUpdateStatus") in ("Successful", "Failed"),
                     "a settled LastUpdateStatus")
    assert settled["LastUpdateStatus"] == "Successful", (
        f"the runtime update ended {settled['LastUpdateStatus']!r} "
        f"({settled.get('LastUpdateStatusReasonCode')!r})")
    assert settled["Runtime"] == _DEPRECATED, f"$LATEST now reports {settled['Runtime']!r}"

    after = _call(lam, fn, "after")
    assert after == {"token": "after", "py": "3.10", "env": f"AWS_Lambda_{_DEPRECATED}"}, (
        f"$LATEST after the update to {_DEPRECATED} answered {after!r}")

    kept = lam.get_function_configuration(FunctionName=fn, Qualifier=frozen)
    assert kept["Runtime"] == _CURRENT, (
        f"version {frozen} reports Runtime {kept['Runtime']!r}, expected {_CURRENT!r}")
    old = _call(lam, fn, "pinned", frozen)
    assert old == {"token": "pinned", "py": "3.13", "env": f"AWS_Lambda_{_CURRENT}"}, (
        f"version {frozen}, published before the update, answered {old!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
