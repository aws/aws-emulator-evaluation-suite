"""get-resource-policy-reads-add-permission-statements-and-they-keep-granting."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-policy-reads-add-permission-statements-and-they-keep-granting"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_REVISION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HANDLER = "def handler(event, context):\n    return {'seen': event.get('token')}\n"
_FIRST_SID = "invoke-by-add-permission"
_SECOND_SID = "read-by-add-permission"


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


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A policy AddPermission built reads back through GetResourcePolicy as the document and
    revision GetPolicy returns, keeps serving its caller, and survives being written back unchanged.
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

    _until_accepted(
        lambda: lam.add_permission(FunctionName=fn, StatementId=_FIRST_SID,
                                   Action="lambda:InvokeFunction", Principal=first_arn),
        "InvalidParameterValueException", "add_permission")
    lam.add_permission(FunctionName=fn, StatementId=_SECOND_SID,
                       Action="lambda:GetFunction", Principal=first_arn)

    legacy = lam.get_policy(FunctionName=fn)
    current = lam.get_resource_policy(ResourceArn=fn_arn)
    assert _REVISION.fullmatch(legacy["RevisionId"]), (
        f"GetPolicy returned revision {legacy['RevisionId']!r}")
    assert _REVISION.fullmatch(current["RevisionId"]), (
        f"GetResourcePolicy returned revision {current['RevisionId']!r}")
    assert current["RevisionId"] == legacy["RevisionId"], (
        f"the two reads name different revisions: {current['RevisionId']!r} "
        f"vs {legacy['RevisionId']!r}")
    doc = json.loads(current["Policy"])
    assert doc == json.loads(legacy["Policy"]), f"the two reads differ: {doc!r}"
    by_sid = {s["Sid"]: s for s in doc["Statement"]}
    assert set(by_sid) == {_FIRST_SID, _SECOND_SID}, f"statement ids were {sorted(by_sid)!r}"
    invoke_stmt = by_sid[_FIRST_SID]
    shape = (invoke_stmt["Effect"], invoke_stmt["Principal"], invoke_stmt["Action"],
             invoke_stmt["Resource"])
    assert shape == ("Allow", {"AWS": first_arn}, "lambda:InvokeFunction", fn_arn), (
        f"the AddPermission statement read back as {shape!r}")

    first, _ = _session_client(ctx, first_arn, "first-caller")
    second, second_session = _session_client(ctx, second_arn, "second-caller")
    got = _settle(ctx, first, fn, "p1", want_ok=True)
    assert got == ("ok", "p1"), f"the AddPermission grant must serve its caller, got {got!r}"
    name = first.get_function(FunctionName=fn)["Configuration"]["FunctionName"]
    assert name == fn, f"the GetFunction grant returned configuration for {name!r}"
    got = _invoke_outcome(second, fn, "q1")
    assert got == _refusal(second_session, fn_arn), (
        f"an ungranted role must be refused, got {got!r}")

    rewritten = lam.put_resource_policy(ResourceArn=fn_arn, Policy=current["Policy"],
                                        RevisionId=current["RevisionId"])
    assert _REVISION.fullmatch(rewritten["RevisionId"]), (
        f"the rewrite returned revision {rewritten['RevisionId']!r}")
    assert rewritten["RevisionId"] != current["RevisionId"], (
        f"a write must mint a new revision, got {rewritten['RevisionId']!r} again")
    assert _statement_ids(lam, fn) == {_FIRST_SID, _SECOND_SID}, "the rewrite lost a statement"
    got = _settle(ctx, first, fn, "p2", want_ok=True)
    assert got == ("ok", "p2"), f"the rewritten grant must still serve its caller, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
