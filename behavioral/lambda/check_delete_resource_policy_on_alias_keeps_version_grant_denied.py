"""delete-resource-policy-on-alias-keeps-version-grant-denied."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-policy-on-alias-keeps-version-grant-denied"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SESSION = "qualifier-scope"
_ALIAS = "stable"
_CODE = "import os\n\ndef go(event, context):\n    return {'v': os.environ['AWS_LAMBDA_FUNCTION_VERSION'], 'k': event['k']}\n"
_GONE = ("ResourceNotFoundException", "The resource you requested does not exist.")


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


def _zip() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _CODE)
    return out.getvalue()


def _trust_for(principal: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]})


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _new_function(lam, name: str, role_arn: str) -> str:
    """CreateFunction, retrying only the refusal of a role Lambda cannot assume yet."""
    for attempt in range(1, 11):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.go",
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 10:
                raise
            time.sleep(min(2 ** attempt, 10))  # execution role propagation
    raise AssertionError("CreateFunction retries exhausted")


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function state became {state!r}, not Active"
        assert time.monotonic() < deadline, f"function still {state!r} at the deadline"
        time.sleep(1)


def _session(ctx, role_arn: str) -> dict:
    """Credentials of a session of ``role_arn``; AccessDenied retries while the trust propagates."""
    sts = ctx.client("sts")
    for attempt in range(1, 11):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": cred["AccessKeyId"],
                    "aws_secret_access_key": cred["SecretAccessKey"],
                    "aws_session_token": cred["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 10:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("AssumeRole retries exhausted")


def _grant_doc(resource: str, principal_arn: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "QualifiedCaller", "Effect": "Allow", "Principal": {"AWS": principal_arn},
        "Action": "lambda:InvokeFunction", "Resource": resource}]})


def _invoke(client, name: str, qualifier: str, k: str):
    resp = client.invoke(FunctionName=name, Qualifier=qualifier, Payload=json.dumps({"k": k}).encode())
    return json.loads(resp["Payload"].read())


def _when_allowed(ctx, call):
    """``call()`` once its grant is in force; only AccessDeniedException is waited through."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    nap = 1.0
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > deadline:
                raise
        time.sleep(nap)  # resource policy propagation
        nap = min(nap * 2, 8.0)


def _when_denied(ctx, call) -> tuple:
    """(code, message) of the first refusal of ``call()`` after its grant was deleted."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    nap = 1.0
    while True:
        try:
            got = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        assert time.monotonic() < deadline, f"the invoke still succeeded after its policy was deleted: {got!r}"
        time.sleep(nap)
        nap = min(nap * 2, 8.0)


def _until_gone(ctx, lam, arn: str) -> tuple:
    """GetResourcePolicy of ``arn`` polled until it answers not-found; returns that refusal."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            lam.get_resource_policy(ResourceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
            raise
        assert time.monotonic() < deadline, f"the policy of {arn} was still readable after its delete"
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteResourcePolicy on an alias ARN removes that alias's policy alone: the alias stops
    authorizing its caller while the version's own policy still serves it, until that is deleted too.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-rpdel-")
    exec_role = ctx.unique_name("sim2real-rpdel-exec-")
    caller_role = ctx.unique_name("sim2real-rpdel-call-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    exec_arn = iam.create_role(RoleName=exec_role, Tags=labels,
                               AssumeRolePolicyDocument=_trust_for({"Service": "lambda.amazonaws.com"}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    caller_arn = iam.create_role(RoleName=caller_role, Tags=labels,
                                 AssumeRolePolicyDocument=_trust_for({"AWS": f"arn:aws:iam::{ctx.account}:root"}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _new_function(lam, fn, exec_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first PublishVersion returned Version {version!r}, expected '1'"
    version_arn = f"{fn_arn}:{version}"
    alias_arn = lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:{_ALIAS}", f"CreateAlias returned AliasArn {alias_arn!r}"

    for arn in (alias_arn, version_arn):
        lam.put_resource_policy(ResourceArn=arn, Policy=_grant_doc(arn, caller_arn))
        ctx.on_cleanup(_teardown(lambda a=arn: lam.delete_resource_policy(ResourceArn=a),
                                 "ResourceNotFoundException"))

    caller = ctx.client("lambda", creds=_session(ctx, caller_arn))
    via_alias = _when_allowed(ctx, lambda: _invoke(caller, fn, _ALIAS, "a1"))
    assert via_alias == {"v": "1", "k": "a1"}, f"the alias invoke returned {via_alias!r}"
    via_version = _when_allowed(ctx, lambda: _invoke(caller, fn, version, "v1"))
    assert via_version == {"v": "1", "k": "v1"}, f"the version invoke returned {via_version!r}"

    lam.delete_resource_policy(ResourceArn=alias_arn)
    gone = _until_gone(ctx, lam, alias_arn)
    assert gone == _GONE, f"GetResourcePolicy of the alias after its delete answered {gone!r}, expected {_GONE!r}"
    kept = json.loads(lam.get_resource_policy(ResourceArn=version_arn)["Policy"])
    kept_sids = [s.get("Sid") for s in kept["Statement"]]
    assert kept_sids == ["QualifiedCaller"], f"the version's policy now holds statements {kept_sids!r}"

    session_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{caller_role}/{_SESSION}"

    def denial(resource: str) -> tuple:
        return ("AccessDeniedException",
                f"User: {session_arn} is not authorized to perform: lambda:InvokeFunction on resource: "
                f"{resource} because no identity-based policy allows the lambda:InvokeFunction action")

    alias_refusal = _when_denied(ctx, lambda: _invoke(caller, fn, _ALIAS, "a2"))
    assert alias_refusal == denial(alias_arn), (
        f"invoking the alias after its policy was deleted answered {alias_refusal!r}, expected {denial(alias_arn)!r}"
    )
    still = _invoke(caller, fn, version, "v2")
    assert still == {"v": "1", "k": "v2"}, f"the version grant stopped serving after the alias delete: {still!r}"

    lam.delete_resource_policy(ResourceArn=version_arn)
    gone_v = _until_gone(ctx, lam, version_arn)
    assert gone_v == _GONE, f"GetResourcePolicy of the version after its delete answered {gone_v!r}"
    version_refusal = _when_denied(ctx, lambda: _invoke(caller, fn, version, "v3"))
    assert version_refusal == denial(version_arn), (
        f"invoking the version after its policy was deleted answered {version_refusal!r}"
    )
    function_alive = lam.get_function(FunctionName=fn, Qualifier=_ALIAS)["Configuration"]["Version"]
    assert function_alive == "1", f"the alias resolves to version {function_alive!r} after the deletes"

    lam.put_resource_policy(ResourceArn=alias_arn, Policy=_grant_doc(alias_arn, caller_arn))
    restored = _when_allowed(ctx, lambda: _invoke(caller, fn, _ALIAS, "a3"))
    assert restored == {"v": "1", "k": "a3"}, f"the alias invoke after its grant was put back returned {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
