"""get-session-token-session-calls-to-iam-and-sts-operations."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-token-session-calls-to-iam-and-sts-operations"
GROUP = "overly-permissive"
SERVICES = ["sts"]

_PACE_S = 2
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_NOT_YET = frozenset({"AccessDenied", *_FRESH_CREDENTIAL_CODES})
_POLICY = "sim2real-behav-gst-policy"

# Each call a GetSessionToken session without MFA makes, and AWS's answer: "ok", or the error
# code and message. "{op}" stands for the operation's name.
_REFUSED_BY_STS = ("AccessDenied", "Cannot call {op} with session credentials")
_TOKEN_INVALID = ("InvalidClientTokenId", "The security token included in the request is invalid")
_JUNK = "not-an-encoded-authorization-message"
# STS answers the junk message by its decoding, not with a session-credentials refusal.
_NOT_VALID = ("InvalidAuthorizationMessageException",
              "Message is not valid: [-98, -117, 126, 106, 127, -98, -99, -54, 29, 121, -33, -102, -70, "
              "-40, 104, -82, 44, -38, -74, 42, 39, -6, 103, -84, -79, -88, 30]")
_EXPECTED = {
    "iam:GetUser": _TOKEN_INVALID,
    "sts:GetAccessKeyInfo": "ok",
    "sts:DecodeAuthorizationMessage": _NOT_VALID,
    "sts:GetFederationToken": _REFUSED_BY_STS,
    "sts:GetSessionToken": _REFUSED_BY_STS,
    "sts:AssumeRole": "ok",
    "sts:GetCallerIdentity": "ok",
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GetSessionToken session without MFA, under an allow-all user policy, is refused by IAM as an
    invalid token and by STS's GetFederationToken and GetSessionToken, each worded, while
    AssumeRole, GetCallerIdentity, GetAccessKeyInfo and DecodeAuthorizationMessage serve it.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    allow_all = {"Version": "2012-10-17",
                 "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}

    user_name = ctx.unique_name("sim2real-behav-gst-")
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user_name), "NoSuchEntity"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY,
                        PolicyDocument=json.dumps(allow_all))
    ctx.on_cleanup(_teardown(lambda: iam.delete_user_policy(UserName=user_name, PolicyName=_POLICY),
                             "NoSuchEntity"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user_name, AccessKeyId=key_id), "NoSuchEntity"))
    long_term = {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}

    role_name = ctx.unique_name("sim2real-behav-gst-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    # Positive control: the user's own long-term key reaches IAM and AssumeRole.
    user_iam = ctx.client("iam", creds=long_term)
    user_sts = ctx.client("sts", creds=long_term)
    control_iam = _until_settled(ctx, lambda: user_iam.get_user(UserName=user_name))
    control_role = _until_settled(
        ctx, lambda: user_sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-control"))

    c = _until_settled_value(ctx, lambda: user_sts.get_session_token(DurationSeconds=3600))
    session = {"aws_access_key_id": c["Credentials"]["AccessKeyId"],
               "aws_secret_access_key": c["Credentials"]["SecretAccessKey"],
               "aws_session_token": c["Credentials"]["SessionToken"]}
    s_iam, s_sts = ctx.client("iam", creds=session), ctx.client("sts", creds=session)
    calls = {
        "iam:GetUser": lambda: s_iam.get_user(UserName=user_name),
        "sts:GetAccessKeyInfo": lambda: s_sts.get_access_key_info(AccessKeyId=key_id),
        "sts:DecodeAuthorizationMessage": lambda: s_sts.decode_authorization_message(
            EncodedMessage=_JUNK),
        "sts:GetFederationToken": lambda: s_sts.get_federation_token(Name="sim2real-gst"),
        "sts:GetSessionToken": lambda: s_sts.get_session_token(DurationSeconds=900),
        "sts:AssumeRole": lambda: s_sts.assume_role(RoleArn=role_arn,
                                                    RoleSessionName="sim2real-from-gst"),
        "sts:GetCallerIdentity": lambda: s_sts.get_caller_identity(),
    }
    # The session's own identity answers first, so a refusal below is not a fresh credential.
    _outcome(ctx, calls["sts:GetCallerIdentity"], retry_fresh=True)
    observed = {name: _outcome(ctx, fn) for name, fn in calls.items()
                if name not in ("iam:GetUser", "sts:AssumeRole")}
    # The new role's trust is read by STS replicas that may lag the control's: retry AccessDenied.
    observed["sts:AssumeRole"] = _until_settled(ctx, calls["sts:AssumeRole"])
    # IAM may not know a session minted seconds ago: a token refusal must outlast that window.
    observed["iam:GetUser"] = _outcome(ctx, calls["iam:GetUser"], retry_fresh=True, cap_s=30.0)

    want = {}
    for name, expected in _EXPECTED.items():
        if expected == "ok":
            want[name] = ("OK", None)
        else:
            want[name] = (expected[0], expected[1].format(op=name.split(":", 1)[1]))
    assert (control_iam, control_role) == (("OK", None), ("OK", None)), (
        f"the user's long-term key must reach GetUser and AssumeRole; got {control_iam!r}, "
        f"{control_role!r}"
    )
    wrong = [f"{name}: got {observed[name]!r}" for name in want if observed[name] != want[name]]
    # Only the mismatches, so every one fits the report.
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn, *, retry_fresh: bool = False, cap_s: float = 60.0):
    """("OK", None) on success, else (code, message). With retry_fresh, a code of credentials
    still propagating is retried for up to cap_s; otherwise every code is the answer."""
    deadline = time.monotonic() + _limit(ctx, cap_s)
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            fresh = err.get("Code") in _FRESH_CREDENTIAL_CODES
            if retry_fresh and fresh and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))
        return "OK", None


def _until_settled(ctx, fn):
    """The outcome of fn once a new user's key and policy are in effect (bounded)."""
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        got = _outcome(ctx, fn, retry_fresh=True)
        if got[0] not in _NOT_YET or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _until_settled_value(ctx, fn):
    """fn's response once a new user's key and policy are in effect; raises past the bound."""
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _NOT_YET or time.monotonic() >= deadline:
                raise
        time.sleep(2)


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
