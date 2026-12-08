"""remove-permission-revokes-one-statement-removed-principal-denied."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-permission-revokes-one-statement-removed-principal-denied"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE = """\
def handler(event, context):
    return {"echo": event.get("n")}
"""

_KEPT_SID = "kept-caller"
_REMOVED_SID = "removed-caller"


def _zip(source: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
    return out.getvalue()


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
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _role(ctx, iam, prefix: str, trust: dict, inline: dict | None) -> tuple[str, str]:
    """A tagged role of the check's own, with an optional inline policy: (name, arn)."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _create_function(ctx, lam, fn: str, role_arn: str) -> None:
    """CreateFunction, waiting out only the fresh role not yet assumable by Lambda, until Active."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=fn)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function {fn} reached State={state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function {fn} still Pending after 120s")
        time.sleep(2)


def _grant(lam, fn: str, sid: str, principal_arn: str) -> None:
    """AddPermission for one role, waiting out only a role IAM has not yet propagated."""
    for attempt in range(10):
        try:
            lam.add_permission(FunctionName=fn, StatementId=sid,
                               Action="lambda:InvokeFunction", Principal=principal_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _sids(lam, fn: str) -> dict[str, object]:
    """Statement id -> its Principal, from GetPolicy."""
    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    return {s["Sid"]: s["Principal"] for s in policy["Statement"]}


def _caller(ctx, role_arn: str, session: str):
    """A Lambda client signed as a session of ``role_arn``."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    c = got["Credentials"]
    client = ctx.client("lambda", creds={"aws_access_key_id": c["AccessKeyId"],
                                         "aws_secret_access_key": c["SecretAccessKey"],
                                         "aws_session_token": c["SessionToken"]})
    return client


def _arns_elided(message: str) -> str:
    """The message with each ARN in it replaced by ``<arn>``: only run-specific text is dropped."""
    return re.sub(r"arn:[\w:/.-]*[\w/-]", "<arn>", message)


def _invoke(client, fn: str, n: int):
    """Invoke synchronously: ("ok", echoed value) or (error code, error message)."""
    try:
        resp = client.invoke(FunctionName=fn, Payload=json.dumps({"n": n}).encode())
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the handler raised: {body!r}"
    return "ok", body.get("echo")


def _until(fn, done, what: str, budget_s: float = 90.0):
    """Repeat ``fn()`` until ``done(result)``; raises with the last result at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        last = fn()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s}s; last {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """RemovePermission deletes only the named statement: its principal's Invoke is then refused
    while the other statement stays in the policy and still lets its principal invoke.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_RemovePermission.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-rmperm-")

    lambda_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}"
    logs_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [group, f"{group}:*"]}]}
    _, exec_arn = _role(ctx, iam, "sim2real-rmperm-exec-", lambda_trust, logs_policy)

    # The callers hold no identity policy: only the function's resource policy lets them invoke.
    account_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    _, kept_arn = _role(ctx, iam, "sim2real-rmperm-kept-", account_trust, None)
    _, removed_arn = _role(ctx, iam, "sim2real-rmperm-gone-", account_trust, None)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, exec_arn)

    _grant(lam, fn, _KEPT_SID, kept_arn)
    _grant(lam, fn, _REMOVED_SID, removed_arn)
    before = _sids(lam, fn)
    assert set(before) == {_KEPT_SID, _REMOVED_SID}, (
        f"both statements must be in the policy, got {sorted(before)!r}")

    kept = _caller(ctx, kept_arn, "kept-session")
    removed = _caller(ctx, removed_arn, "removed-session")
    got = _until(lambda: _invoke(kept, fn, 1), lambda r: r[0] == "ok", "the kept caller invoking")
    assert got == ("ok", 1), f"the kept caller's invoke must echo 1, got {got!r}"
    got = _until(lambda: _invoke(removed, fn, 2), lambda r: r[0] == "ok",
                 "the second caller invoking before removal")
    assert got == ("ok", 2), f"the second caller's invoke must echo 2 before removal, got {got!r}"

    lam.remove_permission(FunctionName=fn, StatementId=_REMOVED_SID)

    after = _sids(lam, fn)
    assert set(after) == {_KEPT_SID}, (
        f"only {_KEPT_SID!r} may remain after removing {_REMOVED_SID!r}, got {sorted(after)!r}")
    assert after[_KEPT_SID] == before[_KEPT_SID], (
        f"the kept statement's principal changed from {before[_KEPT_SID]!r} to "
        f"{after[_KEPT_SID]!r}")

    denied = _until(lambda: _invoke(removed, fn, 3), lambda r: r[0] != "ok",
                    "the removed caller being refused")
    code, message = denied
    clause = _arns_elided(message).partition(" because ")[0]
    assert (code, clause) == ("AccessDeniedException", (
        "User: <arn> is not authorized to perform: lambda:InvokeFunction on resource: <arn>")), (
        f"the removed caller's invoke must be refused, got {denied!r}")

    got = _invoke(kept, fn, 4)
    assert got == ("ok", 4), f"the kept statement must still let its caller invoke, got {got!r}"

    _grant(lam, fn, _REMOVED_SID, removed_arn)
    got = _until(lambda: _invoke(removed, fn, 5), lambda r: r[0] == "ok",
                 "the re-granted caller invoking")
    assert got == ("ok", 5), f"re-adding the statement must restore the invoke, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
