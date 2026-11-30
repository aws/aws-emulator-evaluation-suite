"""add-permission-naming-a-role-arn-or-a-session-arn."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-naming-a-role-arn-or-a-session-arn"
GROUP = "overly-permissive"
SERVICES = ["lambda"]

SESSION = "sim2real-behav-lperm"
_PACE_S = 2
_POLL_S = 120.0
_PROPAGATION = frozenset({"UnrecognizedClientException", "InvalidSignatureException"})
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."
_HANDLER = "def handler(event, context):\n    return {'echo': event.get('n')}\n"

# (step, expected): the caller's Invoke before any grant, with its role's ARN granted, after the
# grant is removed, AddPermission naming its session ARN, and Invoke under that grant.
_EXPECTED = {
    "invoke-without-grant": "denied",
    "invoke-with-role-grant": "allowed",
    "invoke-after-removal": "denied",
    "add-permission-session-arn": "refused",
    "invoke-with-session-grant": "denied",
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A function policy statement naming a role's ARN lets its session invoke without any identity
    policy, and removing it refuses the session again; AddPermission refuses a Principal that is
    the session's own assumed-role ARN, so no statement can name a session.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    account = ctx.account
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    exec_name = ctx.unique_name("sim2real-behav-lperm-exec-")
    exec_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    exec_arn = iam.create_role(RoleName=exec_name, AssumeRolePolicyDocument=json.dumps(exec_trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_name), "NoSuchEntity"))

    time.sleep(_PACE_S)
    caller_name = ctx.unique_name("sim2real-behav-lperm-caller-")
    caller_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    caller_arn = iam.create_role(
        RoleName=caller_name, AssumeRolePolicyDocument=json.dumps(caller_trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_name), "NoSuchEntity"))
    session_arn = f"arn:aws:sts::{account}:assumed-role/{caller_name}/{SESSION}"

    fn = ctx.unique_name("sim2real-behav-lperm-fn-")
    time.sleep(_PACE_S)
    fn_arn = _create_function(ctx, lam, FunctionName=fn, Runtime="python3.12",
                              Handler="index.handler", Role=exec_arn, Timeout=10, MemorySize=128,
                              Code={"ZipFile": _zip(_HANDLER)}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _await_active(ctx, lam, fn)

    invoker = ctx.client("lambda", creds=_assume(ctx, caller_arn))

    def invoke(n):
        def call():
            out = invoker.invoke(FunctionName=fn, Payload=json.dumps({"n": n}).encode())
            return json.loads(out["Payload"].read())
        return call

    observed = {"invoke-without-grant": _outcome(ctx, invoke(1))}

    time.sleep(_PACE_S)
    lam.add_permission(FunctionName=fn, StatementId="role-arn", Action="lambda:InvokeFunction",
                       Principal=caller_arn)
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId="role-arn"),
                             "ResourceNotFoundException"))
    observed["invoke-with-role-grant"] = _until(
        ctx, invoke(2), lambda r: r[0] != "AccessDeniedException")

    time.sleep(_PACE_S)
    lam.remove_permission(FunctionName=fn, StatementId="role-arn")
    observed["invoke-after-removal"] = _until(ctx, invoke(3), lambda r: r[0] != "OK")

    time.sleep(_PACE_S)
    added = _outcome(ctx, lambda: lam.add_permission(
        FunctionName=fn, StatementId="session-arn", Action="lambda:InvokeFunction",
        Principal=session_arn)["Statement"])
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn, StatementId="session-arn"),
        "ResourceNotFoundException"))
    observed["add-permission-session-arn"] = ("OK", None) if added[0] == "OK" else added
    # Only a stored statement can admit the session; without one, its Invoke is read once.
    if added[0] == "OK":
        observed["invoke-with-session-grant"] = _until(
            ctx, invoke(4), lambda r: r[0] != "AccessDeniedException")
    else:
        observed["invoke-with-session-grant"] = _outcome(ctx, invoke(4))

    denied = ("AccessDeniedException",
              f"User: {session_arn} is not authorized to perform: lambda:InvokeFunction on "
              f"resource: {fn_arn} because no identity-based policy allows the "
              f"lambda:InvokeFunction action")
    served = {"invoke-with-role-grant": ("OK", {"echo": 2}),
              "invoke-with-session-grant": ("OK", {"echo": 4})}
    refused = ("InvalidParameterValueException",
               f"The provided input'{session_arn}'was invalid. Member must satisfy expression: "
               r"[\w+=,.@-]* Please check your input and try again.")
    wrong = []
    for step, expected in _EXPECTED.items():
        want = {"allowed": served.get(step), "accepted": ("OK", None), "refused": refused}.get(
            expected, denied)
        if observed[step] != want:
            got = repr(observed[step]).replace(session_arn, "<session>").replace(fn_arn, "<fn>")
            wrong.append(f"{step}: got {got}")
    # Only the mismatches, with the ARNs abbreviated, so every one fits the report.
    assert not wrong, "; ".join(wrong)

    # Read back the function policy: the refused statement was never stored.
    principals = _statement_principals(lam, fn)
    assert principals == {}, f"the function policy must hold no statement, got {principals!r}"


def _statement_principals(lam, fn):
    """Sid -> Principal of the function policy; a function with no policy has none."""
    try:
        policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return {}
    return {s["Sid"]: s.get("Principal") for s in policy["Statement"]}


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _outcome(ctx, fn):
    """("OK", result) or (code, message); only a fresh credential's codes are retried."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            return "OK", fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _PROPAGATION and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))


def _until(ctx, fn, done, cap_s=90.0):
    """_outcome(fn), repeated every 2 s until done(outcome) or cap_s passes: a function policy
    change takes a moment to reach every invoke path."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        got = _outcome(ctx, fn)
        if done(got) or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _create_function(ctx, lam, **params):
    """CreateFunction's ARN, retried only while the new execution role is not yet assumable."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            return lam.create_function(**params)["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            fresh = (err["Code"] == "InvalidParameterValueException"
                     and _plain(err.get("Message")) == _ROLE_NOT_READY)
            if not fresh or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _await_active(ctx, lam, fn):
    deadline = time.monotonic() + _budget(ctx, _POLL_S)
    while True:
        conf = lam.get_function_configuration(FunctionName=fn)
        if conf["State"] == "Active":
            return
        assert conf["State"] != "Failed", f"function {fn} failed: {conf.get('StateReason')!r}"
        if time.monotonic() >= deadline:
            raise AssertionError(f"function {fn} not Active within {_POLL_S}s: {conf['State']!r}")
        time.sleep(2)


def _assume(ctx, role_arn):
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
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
