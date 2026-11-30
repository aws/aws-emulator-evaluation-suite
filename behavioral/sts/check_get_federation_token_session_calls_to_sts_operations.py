"""get-federation-token-session-calls-to-sts-operations."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-federation-token-session-calls-to-sts-operations"
GROUP = "overly-permissive"
SERVICES = ["sts"]

_PACE_S = 2
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_NOT_YET = frozenset({"AccessDenied", *_FRESH_CREDENTIAL_CODES})
_POLICY = "sim2real-behav-gft-policy"
_JUNK = "not-an-encoded-authorization-message"
# STS answers the junk message by its decoding, not with a session-credentials refusal.
_NOT_VALID = ("InvalidAuthorizationMessageException",
              "Message is not valid: [-98, -117, 126, 106, 127, -98, -99, -54, 29, 121, -33, -102, -70, "
              "-40, 104, -82, 44, -38, -74, 42, 39, -6, 103, -84, -79, -88, 30]")

# Per caller and STS operation, AWS's answer: "ok", or the code and message ("{op}" is the
# operation's name). A federated session may call only GetCallerIdentity; an assumed-role session
# is refused only the token operations that need long-term credentials.
_REFUSED = ("AccessDenied", "Cannot call {op} with session credentials")
_EXPECTED = {
    ("federated", "AssumeRole"): ("AccessDenied", "Roles may not be assumed by federated users"),
    ("federated", "GetAccessKeyInfo"): "ok",
    ("federated", "GetSessionToken"): _REFUSED,
    ("federated", "GetFederationToken"): _REFUSED,
    ("federated", "DecodeAuthorizationMessage"): _NOT_VALID,
    ("federated", "GetCallerIdentity"): "ok",
    ("assumed-role", "GetSessionToken"): _REFUSED,
    ("assumed-role", "GetAccessKeyInfo"): "ok",
    ("assumed-role", "DecodeAuthorizationMessage"): _NOT_VALID,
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
    """A GetFederationToken session with an allow-all policy is refused AssumeRole, GetSessionToken
    and GetFederationToken, each worded, but served GetCallerIdentity, GetAccessKeyInfo and
    DecodeAuthorizationMessage; an assumed-role session is refused only GetSessionToken.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetFederationToken.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    allow_all = {"Version": "2012-10-17",
                 "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}

    user_name = ctx.unique_name("sim2real-behav-gft-")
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

    role_name = ctx.unique_name("sim2real-behav-gft-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=json.dumps(allow_all))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                             "NoSuchEntity"))

    user_sts = ctx.client("sts", creds=long_term)
    # Positive control: the user's long-term key may assume the role the federated session asks for.
    control = _until_settled(
        ctx, lambda: user_sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-control"))
    federated = _creds(_settled_value(ctx, lambda: user_sts.get_federation_token(
        Name="sim2real-gft", Policy=json.dumps(allow_all), DurationSeconds=900)))
    assumed = _creds(_settled_value(ctx, lambda: user_sts.assume_role(
        RoleArn=role_arn, RoleSessionName="sim2real-role-session")))

    def operations(sts):
        return {
            "AssumeRole": lambda: sts.assume_role(RoleArn=role_arn,
                                                  RoleSessionName="sim2real-nested"),
            "GetAccessKeyInfo": lambda: sts.get_access_key_info(AccessKeyId=key_id),
            "GetSessionToken": lambda: sts.get_session_token(DurationSeconds=900),
            "GetFederationToken": lambda: sts.get_federation_token(Name="sim2real-nested"),
            "DecodeAuthorizationMessage": lambda: sts.decode_authorization_message(
                EncodedMessage=_JUNK),
            "GetCallerIdentity": lambda: sts.get_caller_identity(),
        }

    observed = {}
    for caller, creds in (("federated", federated), ("assumed-role", assumed)):
        ops = operations(ctx.client("sts", creds=creds))
        # The session's identity answers first, so no refusal below is a credential still settling.
        _outcome(ctx, ops["GetCallerIdentity"], retry_fresh=True)
        if caller == "assumed-role":
            # The role's allow-all policy is in effect once an action it alone allows succeeds; a
            # new role's policy can take minutes to reach every STS replica.
            _until_settled(ctx, ops["GetAccessKeyInfo"], cap_s=300.0)
        for op, fn in ops.items():
            if (caller, op) in _EXPECTED:
                observed[(caller, op)] = _outcome(ctx, fn)

    want = {}
    for key_, expected in _EXPECTED.items():
        want[key_] = ("OK", None) if expected == "ok" else (
            expected[0], expected[1].format(op=key_[1]))
    assert control == ("OK", None), f"the user's own key must assume the role; got {control!r}"
    wrong = [f"{k}: got {observed[k]!r}" for k in want if observed[k] != want[k]]
    # Only the mismatches, so every one fits the report.
    assert not wrong, "; ".join(wrong).replace(account, "<account>")


def _creds(response) -> dict:
    c = response["Credentials"]
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn, *, retry_fresh: bool = False):
    """("OK", None) on success, else (code, message). With retry_fresh, a code of credentials
    still propagating is retried within a bound; otherwise every code is the answer."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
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


def _until_settled(ctx, fn, cap_s: float = 90.0):
    """The outcome of fn once a new user's key and policies are in effect (bounded by cap_s)."""
    deadline = time.monotonic() + _limit(ctx, cap_s)
    while True:
        got = _outcome(ctx, fn, retry_fresh=True)
        if got[0] not in _NOT_YET or time.monotonic() >= deadline:
            return got
        time.sleep(2)


def _settled_value(ctx, fn):
    """The response of fn once a new user's key and policies apply; raises past the bound."""
    deadline = time.monotonic() + _limit(ctx, 90.0)
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or time.monotonic() >= deadline:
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
