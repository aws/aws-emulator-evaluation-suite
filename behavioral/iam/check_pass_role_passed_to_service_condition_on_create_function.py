"""pass-role-passed-to-service-condition-on-create-function."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pass-role-passed-to-service-condition-on-create-function"
GROUP = "overly-permissive"
SERVICES = ["iam"]

SESSION = "sim2real-behav-passrole"
_PACE_S = 2
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_POLICY = "sim2real-behav-passrole-policy"
# Lambda refuses a role it cannot assume yet while a new trust policy propagates.
_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction is refused when the caller's iam:PassRole names another service in
    iam:PassedToService, worded as an iam:PassRole denial on the role, and creates nothing; naming
    lambda.amazonaws.com instead lets the same call create the function.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#ck_PassedToService
    """
    account, region = ctx.account, ctx.region
    iam, lam = ctx.client("iam"), ctx.client("lambda")

    exec_name = ctx.unique_name("sim2real-behav-passrole-exec-")
    exec_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    exec_arn = iam.create_role(RoleName=exec_name, AssumeRolePolicyDocument=json.dumps(exec_trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_name), "NoSuchEntity"))

    caller_name = ctx.unique_name("sim2real-behav-passrole-caller-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    caller_arn = iam.create_role(RoleName=caller_name, AssumeRolePolicyDocument=json.dumps(trust),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=caller_name), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=caller_name,
                                                            PolicyName=_POLICY), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-behav-passrole-")
    fn_arn = f"arn:aws:lambda:{region}:{account}:function:{fn_name}"
    # Registered before any create: the function goes before the role it runs as.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))

    def put_policy(passed_to: str) -> None:
        doc = {"Version": "2012-10-17", "Statement": [
            # CreateFunction with Tags also needs lambda:TagResource on the function.
            {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:TagResource"],
             "Resource": fn_arn},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn,
             "Condition": {"StringEquals": {"iam:PassedToService": passed_to}}},
        ]}
        time.sleep(_PACE_S)  # pacing between mutating calls
        iam.put_role_policy(RoleName=caller_name, PolicyName=_POLICY,
                            PolicyDocument=json.dumps(doc))

    put_policy("ec2.amazonaws.com")
    session = ctx.client("lambda", creds=_session(ctx, caller_arn))
    code = _zip()

    def create():
        time.sleep(_PACE_S)  # pacing between mutating calls
        return session.create_function(
            FunctionName=fn_name, Runtime="python3.12", Role=exec_arn, Handler="index.handler",
            Code={"ZipFile": code}, Tags={"sim2real": CHECK})

    # The policy is in effect once CreateFunction is no longer refused for lack of a
    # lambda:CreateFunction allow: from then on its refusal is the PassRole one.
    refused = _until(ctx, create, lambda r: "lambda:CreateFunction" not in str(r[1]))
    after_refusal = _outcome(ctx, lambda: lam.get_function(FunctionName=fn_name))

    put_policy("lambda.amazonaws.com")
    # The new policy is in effect once the same call stops being refused on iam:PassRole.
    created = _until(ctx, create, lambda r: r[0] != "AccessDeniedException")
    if created == ("InvalidParameterValueException", _ROLE_NOT_READY):
        created = _until_created(ctx, create)
    state = _outcome(ctx, lambda: lam.get_function(FunctionName=fn_name))

    session_arn = f"arn:aws:sts::{account}:assumed-role/{caller_name}/{SESSION}"
    want_refused = ("AccessDeniedException",
                    f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
                    f"{exec_arn} because no identity-based policy allows the iam:PassRole action")
    want_absent = ("ResourceNotFoundException", f"Function not found: {fn_arn}")
    got = {"refused": refused, "after_refusal": after_refusal, "created": created, "state": state}
    want = {"refused": want_refused, "after_refusal": want_absent, "created": ("OK", None),
            "state": ("OK", None)}
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    wrong = [f"{k}: got {got[k]!r}" for k in want if got[k] != want[k]]
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return {}\n")
    return buf.getvalue()


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn):
    """("OK", None) on success, else (code, message); propagating credentials are retried."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            if err.get("Code") in _FRESH_CREDENTIAL_CODES and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))
        return "OK", None


def _until_created(ctx, create):
    """create's outcome, retrying only while Lambda cannot yet assume the new execution role."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
    while True:
        got = _outcome(ctx, create)
        not_ready = got == ("InvalidParameterValueException", _ROLE_NOT_READY)
        if not not_ready or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _until(ctx, fn, settled) -> tuple:
    """fn's outcome once settled(outcome) holds, retried with a backoff from 2 s while a new
    identity policy reaches Lambda, within a bounded wait; the last outcome past the bound."""
    deadline = time.monotonic() + _limit(ctx, 300.0)
    delay = 2.0
    while True:
        got = _outcome(ctx, fn)
        if settled(got) or time.monotonic() >= deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _session(ctx, role_arn: str) -> dict:
    """Credentials of a session of role_arn, retrying while a new role is not yet assumable."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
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
