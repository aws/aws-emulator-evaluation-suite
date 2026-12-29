"""add-permission-reusing-a-put-resource-policy-statement-id-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-reusing-a-put-resource-policy-statement-id-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_REVISION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HANDLER = "def handler(event, context):\n    return {'seen': event.get('token')}\n"
_FIRST_SID = "document-grant"
_SECOND_SID = "appended-grant"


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _new_role(ctx, iam, label: str, principal: dict) -> tuple[str, str]:
    """A tagged role with no permissions policy, trusted by ``principal``: (name, arn)."""
    name = ctx.unique_name(f"sim2real-rpo-{label}")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _until_accepted(call, code: str, what: str):
    """``call()``, retried with backoff only while it answers ``code`` (a role propagating)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 12))
    raise AssertionError(f"{what} never accepted")


def _session_client(ctx, role_arn: str, label: str):
    """A Lambda client signed by a fresh session of ``role_arn``, and that session's ARN."""
    sts = ctx.client("sts")
    got = _until_accepted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=label),
        "AccessDenied", f"assume {label}")
    creds = got["Credentials"]
    client = ctx.client("lambda", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, got["AssumedRoleUser"]["Arn"]


def _invoke_outcome(client, fn: str, token: str):
    """``("ok", seen)`` for a served invoke, ``(code, message)`` for a refused one."""
    try:
        resp = client.invoke(FunctionName=fn, Payload=json.dumps({"token": token}).encode())
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler failed: {body!r}"
    return "ok", body.get("seen")


def _settle(ctx, client, fn: str, token: str, want_ok: bool):
    """Invoke until the outcome is served (``want_ok``) or refused; policy changes take a moment."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90)))
    while True:
        got = _invoke_outcome(client, fn, token)
        if (got[0] == "ok") == want_ok or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _refusal(session_arn: str, fn_arn: str) -> tuple[str, str]:
    """The Invoke refusal a same-account session gets when no statement grants it."""
    return (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: lambda:InvokeFunction on "
        f"resource: {fn_arn} because no identity-based policy allows the "
        "lambda:InvokeFunction action",
    )


def _statement_ids(lam, fn: str) -> set[str]:
    return {s["Sid"] for s in json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]}


def _error(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """AddPermission reusing a statement id of a PutResourcePolicy document fails with
    ResourceConflictException and grants nothing; a new statement id is appended to the document.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    _, exec_arn = _new_role(ctx, iam, "exec", {"Service": "lambda.amazonaws.com"})
    account_root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    _, first_arn = _new_role(ctx, iam, "first", account_root)
    _, second_arn = _new_role(ctx, iam, "second", account_root)

    fn = ctx.unique_name("sim2real-rpo-fn")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _until_accepted(
        lambda: lam.create_function(
            FunctionName=fn, Runtime="python3.12", Role=exec_arn, Handler="main.handler",
            Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
            Tags={"sim2real": CHECK}),
        "InvalidParameterValueException", "create_function")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_arn = created["FunctionArn"]
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}", (
        f"CreateFunction returned FunctionArn {fn_arn!r}")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    document = {"Version": "2012-10-17", "Statement": [{
        "Sid": _FIRST_SID, "Effect": "Allow", "Principal": {"AWS": first_arn},
        "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}
    _until_accepted(
        lambda: lam.put_resource_policy(ResourceArn=fn_arn, Policy=json.dumps(document)),
        "InvalidParameterValueException", "put_resource_policy")
    before = lam.get_resource_policy(ResourceArn=fn_arn)
    assert _REVISION.fullmatch(before["RevisionId"]), (
        f"the document's revision id was {before['RevisionId']!r}")

    # A role IAM has not yet propagated is refused as an invalid principal.
    for attempt in range(10):
        got = _error(lambda: lam.add_permission(
            FunctionName=fn, StatementId=_FIRST_SID, Action="lambda:InvokeFunction",
            Principal=second_arn))
        if got[0] != "InvalidParameterValueException":
            break
        time.sleep(min(1.5 * 2 ** attempt, 12))
    want = (
        "ResourceConflictException",
        f"The statement id ({_FIRST_SID}) provided already exists. Please provide a new statement "
        "id, or remove the existing statement.",
    )
    assert got == want, f"the reused id answered {got!r}"

    after = lam.get_resource_policy(ResourceArn=fn_arn)
    assert after["RevisionId"] == before["RevisionId"], (
        f"the refused AddPermission moved the revision to {after['RevisionId']!r}")
    assert json.loads(after["Policy"]) == json.loads(before["Policy"]), (
        f"the refused AddPermission changed the document: {after['Policy']!r}")
    second, second_session = _session_client(ctx, second_arn, "second-caller")
    got = _invoke_outcome(second, fn, "r1")
    assert got == _refusal(second_session, fn_arn), f"the refused grant must not serve, got {got!r}"

    lam.add_permission(FunctionName=fn, StatementId=_SECOND_SID,
                       Action="lambda:InvokeFunction", Principal=second_arn)
    sids = _statement_ids(lam, fn)
    assert sids == {_FIRST_SID, _SECOND_SID}, f"the new id must join the document: {sids!r}"
    appended = lam.get_resource_policy(ResourceArn=fn_arn)["RevisionId"]
    assert _REVISION.fullmatch(appended), f"the appended policy's revision id was {appended!r}"
    assert appended != before["RevisionId"], f"the accepted AddPermission kept {appended!r}"
    got = _settle(ctx, second, fn, "r2", want_ok=True)
    assert got == ("ok", "r2"), f"the appended grant must serve its caller, got {got!r}"
    first, _ = _session_client(ctx, first_arn, "first-caller")
    got = _settle(ctx, first, fn, "d1", want_ok=True)
    assert got == ("ok", "d1"), f"the document's own grant must still serve, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
