"""function-on-deprecated-python-runtime-creates-and-runs-that-interpreter."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-on-deprecated-python-runtime-creates-and-runs-that-interpreter"
GROUP = "runtime-lifecycle"
SERVICES = ["lambda"]

# Past its deprecation date and before the date Lambda blocks function creation on it.
# eol-subject: the deprecated runtime is the behaviour under test
_RUNTIME = "python3.9"

_SOURCE = """
import os
import sys


def handler(event, context):
    print("probe-mark " + str(event.get("mark")))
    return {
        "mark": event.get("mark"),
        "interpreter": list(sys.version_info[:2]),
        "execution_env": os.environ.get("AWS_EXECUTION_ENV"),
    }
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete ``name`` until three reads in a row find it gone; raise when it keeps coming back."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still reappears after {budget_s}s")
            time.sleep(2.0)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx, iam, fn: str) -> str:
    """A role Lambda may assume, allowed to write only this function's own log group."""
    name = ctx.unique_name("sim2real-deprt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [group_arn, f"{group_arn}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="own-log-group",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="own-log-group"),
        "NoSuchEntity"))
    return role["Arn"]


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settled(ctx, lam, fn: str, qualifier: str | None = None) -> dict:
    """The function configuration once State leaves Pending, polled within the check's budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    extra = {"Qualifier": qualifier} if qualifier else {}
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn, **extra)
        if cfg.get("State") in ("Active", "Failed"):
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"function never left State {cfg.get('State')!r}")
        time.sleep(1.0)


def _invoke(lam, fn: str, mark: str, qualifier: str | None = None) -> dict:
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"mark": mark}).encode(), **extra)
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"Invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:300]!r}")
    return {"body": json.loads(body), "executed": resp.get("ExecutedVersion")}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A function created on a runtime past its deprecation date, before creation is blocked, is
    Active and runs its handler on that runtime's interpreter, on $LATEST and a published version.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-deprt-fn-")
    role_arn = _execution_role(ctx, iam, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    created = _create_function(
        lam, FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, MemorySize=128, Timeout=10, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}",
        created["FunctionArn"]), f"CreateFunction returned FunctionArn {created['FunctionArn']!r}"
    assert created["Runtime"] == _RUNTIME, f"CreateFunction echoed Runtime {created['Runtime']!r}"

    cfg = _settled(ctx, lam, fn)
    assert cfg["State"] == "Active", (
        f"the function settled in {cfg['State']!r} ({cfg.get('StateReasonCode')!r})")
    assert cfg["Runtime"] == _RUNTIME, f"GetFunctionConfiguration reports {cfg['Runtime']!r}"

    want_version = [int(p) for p in _RUNTIME.removeprefix("python").split(".")]
    want_env = f"AWS_Lambda_{_RUNTIME}"
    mark = ctx.unique_name("latest-")
    got = _invoke(lam, fn, mark)
    assert got["body"] == {"mark": mark, "interpreter": want_version, "execution_env": want_env}, (
        f"$LATEST on {_RUNTIME} answered {got['body']!r}")
    assert got["executed"] == "$LATEST", f"ExecutedVersion was {got['executed']!r}"

    published = lam.publish_version(FunctionName=fn)
    version = published["Version"]
    assert re.fullmatch(r"[0-9]+", version), f"PublishVersion returned Version {version!r}"
    assert published["Runtime"] == _RUNTIME, (
        f"the published version reports Runtime {published['Runtime']!r}")
    vcfg = _settled(ctx, lam, fn, version)
    assert vcfg["State"] == "Active", f"version {version} settled in {vcfg['State']!r}"

    vmark = ctx.unique_name("version-")
    vgot = _invoke(lam, fn, vmark, version)
    assert vgot["body"] == {"mark": vmark, "interpreter": want_version,
                            "execution_env": want_env}, (
        f"version {version} on {_RUNTIME} answered {vgot['body']!r}")
    assert vgot["executed"] == version, (
        f"ExecutedVersion was {vgot['executed']!r}, expected the published {version!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
