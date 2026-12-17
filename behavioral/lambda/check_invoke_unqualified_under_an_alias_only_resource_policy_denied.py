"""invoke-unqualified-under-an-alias-only-resource-policy-denied."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-unqualified-under-an-alias-only-resource-policy-denied"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_HANDLER = "def handler(event, context):\n    return {'seen': event.get('tag')}\n"
_SESSION = "alias-scope-caller"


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


def _trust(principal: dict) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    })


def _code() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", _HANDLER)
    return buf.getvalue()


def _create_fn(lam, name: str, role_arn: str) -> str:
    """Create the function; only a not-yet-assumable execution role is retried."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="svc.handler",
                Code={"ZipFile": _code()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # role propagation
    raise AssertionError("unreachable")


def _active(lam, name: str, budget_s: float = 120.0) -> None:
    """Poll until the function is Active."""
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=name).get("State")
        if state == "Active":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"function never became Active: State={state!r}")
        time.sleep(1)


def _session_creds(sts, role_arn: str) -> dict:
    """Credentials of a session of ``role_arn``, retrying only while the new trust propagates."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # trust policy propagation
    raise AssertionError("unreachable")


def _grant(resource: str, caller_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "CallerInvoke",
            "Effect": "Allow",
            "Principal": {"AWS": caller_arn},
            "Action": "lambda:InvokeFunction",
            "Resource": resource,
        }],
    })


def _invoke(client, name: str, tag: str, qualifier: str | None = None):
    extra = {"Qualifier": qualifier} if qualifier else {}
    out = client.invoke(FunctionName=name, Payload=json.dumps({"tag": tag}).encode(), **extra)
    return json.loads(out["Payload"].read())


def _first_allowed(call, attempts: int = 10):
    """``call()`` once a new grant takes effect; only AccessDeniedException is retried."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))  # resource policy propagation
    raise AssertionError("unreachable")


def _denied(call) -> tuple:
    """(code, message) of the refusal ``call()`` raises; a success raises naming its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the invoke to be denied, but it returned {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A resource policy put on an alias ARN lets its principal invoke that alias only: the same
    principal is denied the unqualified function and the version the alias points to.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-alias-scope-")
    exec_role = ctx.unique_name("sim2real-alias-scope-exec-")
    caller_role = ctx.unique_name("sim2real-alias-scope-caller-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=_trust({"Service": "lambda.amazonaws.com"}),
        Tags=tag,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    caller_arn = iam.create_role(
        RoleName=caller_role, Tags=tag,
        AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{ctx.account}:root"}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    fn_arn = _create_fn(lam, name, exec_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _active(lam, name)
    version = lam.publish_version(FunctionName=name)["Version"]
    assert re.fullmatch(r"[1-9][0-9]*", version), f"PublishVersion returned Version {version!r}"
    alias_arn = lam.create_alias(FunctionName=name, Name="prod", FunctionVersion=version)["AliasArn"]
    assert alias_arn == f"{fn_arn}:prod", f"CreateAlias returned AliasArn {alias_arn!r}"

    lam.put_resource_policy(ResourceArn=alias_arn, Policy=_grant(alias_arn, caller_arn))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=alias_arn),
                             "ResourceNotFoundException"))

    invoker = ctx.client("lambda", creds=_session_creds(ctx.client("sts"), caller_arn))

    served = _first_allowed(lambda: _invoke(invoker, name, "via-alias", "prod"))
    assert served == {"seen": "via-alias"}, f"the alias invoke returned {served!r}"

    for qualifier, resource in ((None, fn_arn), (version, f"{fn_arn}:{version}")):
        code, message = _denied(lambda q=qualifier: _invoke(invoker, name, "direct", q))
        assert code == "AccessDeniedException", f"invoking qualifier {qualifier!r} answered {code!r}"
        assert "is not authorized to perform: lambda:InvokeFunction" in (message or ""), (
            f"invoking qualifier {qualifier!r} was denied with {message!r}"
        )
        named = re.search(r"on resource: (\S+)", message or "")
        assert named and named.group(1) == resource, (
            f"the denial of qualifier {qualifier!r} does not name {resource}: {message!r}"
        )

    absent = _denied(lambda: lam.get_resource_policy(ResourceArn=fn_arn))
    assert absent == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the unqualified function's policy read as {absent!r}; the alias grant must not land there"
    )

    lam.put_resource_policy(ResourceArn=fn_arn, Policy=_grant(fn_arn, caller_arn))
    ctx.on_cleanup(_teardown(lambda: lam.delete_resource_policy(ResourceArn=fn_arn),
                             "ResourceNotFoundException"))
    restored = _first_allowed(lambda: _invoke(invoker, name, "direct"))
    assert restored == {"seen": "direct"}, f"the unqualified invoke after its own grant returned {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
