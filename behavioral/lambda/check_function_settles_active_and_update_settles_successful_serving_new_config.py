"""function-settles-active-and-update-settles-successful-serving-new-config."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-settles-active-and-update-settles-successful-serving-new-config"
GROUP = "function-lifecycle"
SERVICES = ["lambda"]

_SOURCE = '''
import os


def handler(event, context):
    return {"mark": os.environ.get("MARK", "")}
'''

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _gone_ok(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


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
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mark.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, fn_name: str) -> str:
    """A role that may write only the function's own log group."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-settle-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{group}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="own-logs", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="own-logs"), "NoSuchEntity"))
    return arn


def _settle(lam, fn_name: str, field: str, moving: str, target: str,
            budget_s: float = 120.0) -> dict:
    """Configuration once ``field`` reads ``target``; any value but ``moving`` fails at once."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn_name)
        seen = cfg.get(field)
        if seen == target:
            return cfg
        if seen != moving:
            raise AssertionError(f"{field} moved from {moving!r} to {seen!r}, not {target!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} still {moving!r} after {budget_s}s")
        time.sleep(2)


def _mark(lam, fn_name: str) -> str:
    out = lam.invoke(FunctionName=fn_name, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoke answered {out['StatusCode']!r} with {body!r}")
    return body["mark"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A new function settles at State Active and a configuration update at LastUpdateStatus
    Successful, and each settled configuration is the one an invocation then runs with.
    """
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-settle-fn-")
    role_arn = _role(ctx, fn_name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn, Handler="mark.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Environment={"Variables": {"MARK": "first"}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable; Lambda answers this code until it is.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    assert created["State"] in ("Pending", "Active"), f"create answered State {created['State']!r}"

    ready = _settle(lam, fn_name, "State", "Pending", "Active")
    assert _UUID.fullmatch(ready.get("RevisionId") or ""), "RevisionId is not a UUID"
    assert (ready["State"], ready["LastUpdateStatus"]) == ("Active", "Successful"), (
        f"a new function settled at {(ready['State'], ready['LastUpdateStatus'])!r}")
    got = _mark(lam, fn_name)
    assert got == "first", f"the settled function ran with MARK {got!r}"

    upd = lam.update_function_configuration(
        FunctionName=fn_name, Environment={"Variables": {"MARK": "second"}})
    assert upd["LastUpdateStatus"] in ("InProgress", "Successful"), (
        f"update answered LastUpdateStatus {upd['LastUpdateStatus']!r}")
    done = _settle(lam, fn_name, "LastUpdateStatus", "InProgress", "Successful")
    assert (done["State"], done["LastUpdateStatus"]) == ("Active", "Successful"), (
        f"the update settled at {(done['State'], done['LastUpdateStatus'])!r}")
    assert done["Environment"]["Variables"] == {"MARK": "second"}, (
        f"settled environment {done['Environment']['Variables']!r}")
    assert _UUID.fullmatch(done.get("RevisionId") or ""), "the updated RevisionId is not a UUID"
    assert done["RevisionId"] != ready["RevisionId"], "the update left the revision id unchanged"
    got = _mark(lam, fn_name)
    assert got == "second", f"after the update settled the function ran with MARK {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
