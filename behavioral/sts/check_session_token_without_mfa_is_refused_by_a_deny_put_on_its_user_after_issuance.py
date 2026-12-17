"""session-token-without-mfa-is-refused-by-a-deny-put-on-its-user-after-issuance."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-token-without-mfa-is-refused-by-a-deny-put-on-its-user-after-issuance"
GROUP = "session-permissions"
SERVICES = ["sts"]

_SESSION_S = 900
_PROPAGATION = ("AccessDenied", "InvalidClientTokenId")
_ALLOW_POLICY = "list-buckets"
_DENY_POLICY = "deny-list-buckets"


def _drop(fn) -> None:
    """Run a delete; only NoSuchEntity means the thing is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _key_client(ctx, service: str, access_key_id: str, secret: str, token: str | None = None):
    creds = {"aws_access_key_id": access_key_id, "aws_secret_access_key": secret}
    if token is not None:
        creds["aws_session_token"] = token
    return ctx.client(service, creds=creds)


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _until_served(ctx, fn, what: str, cap_s: float = 120.0):
    """Call ``fn`` until it succeeds; AccessDenied and InvalidClientTokenId are IAM propagation."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    delay = 1.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION or time.monotonic() > deadline:
                exc.add_note(f"{what} was never served")
                raise
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _until_refused(ctx, fn, what: str, cap_s: float = 120.0) -> tuple[str, str]:
    """Call ``fn`` until a policy change makes it AccessDenied; any other error raises."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still served after the user's Deny was put")
        time.sleep(1.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _user_with_session(ctx, iam, label: str) -> dict:
    """An IAM user allowed s3:ListAllMyBuckets, its own access key, and a GetSessionToken session
    minted from that key without SerialNumber or TokenCode."""
    user_name = ctx.unique_name(f"sim2real-behav-gst-{label}-")
    user_arn = iam.create_user(
        UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["User"]["Arn"]
    ctx.on_cleanup(lambda n=user_name: _drop(lambda: iam.delete_user(UserName=n)))

    allow = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
    }
    iam.put_user_policy(UserName=user_name, PolicyName=_ALLOW_POLICY, PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(lambda n=user_name: _drop(
        lambda: iam.delete_user_policy(UserName=n, PolicyName=_ALLOW_POLICY)))

    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(lambda n=user_name, k=key_id: _drop(
        lambda: iam.delete_access_key(UserName=n, AccessKeyId=k)))
    long_term = _key_client(ctx, "sts", key_id, key["SecretAccessKey"])

    issued = _until_served(ctx, lambda: long_term.get_session_token(DurationSeconds=_SESSION_S),
                           f"GetSessionToken with the {label} user's new key")
    creds = issued["Credentials"]
    assert creds["AccessKeyId"] != key_id, f"the {label} session reuses the long-term access key id"
    session = _key_client(ctx, "sts", creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"])
    who = _until_served(ctx, session.get_caller_identity, f"GetCallerIdentity with the {label} session")
    assert who["Arn"] == user_arn, f"the {label} session authenticates as {who['Arn']!r}, not its user"
    return {
        "name": user_name,
        "arn": user_arn,
        "session": session,
        "session_s3": _key_client(ctx, "s3", creds["AccessKeyId"], creds["SecretAccessKey"],
                                  creds["SessionToken"]),
        "key_s3": _key_client(ctx, "s3", key_id, key["SecretAccessKey"]),
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A GetSessionToken session minted without SerialNumber or TokenCode carries its IAM user's live
    permissions: a Deny put on the user after issuance refuses the session as it refuses the user's
    own key, while a twin user's session minted alongside it, with no Deny, is still served.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa_sample-code.html
    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetSessionToken.html
    """
    iam = ctx.client("iam")
    denied = _user_with_session(ctx, iam, "deny")
    twin = _user_with_session(ctx, iam, "twin")

    for label, user in (("denied", denied), ("twin", twin)):
        listed = _until_served(ctx, user["session_s3"].list_buckets, f"ListBuckets with the {label} session")
        assert "Buckets" in listed and listed["Owner"]["ID"], (
            f"ListBuckets with the {label} session answered without Buckets or Owner"
        )

    deny = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
    }
    iam.put_user_policy(UserName=denied["name"], PolicyName=_DENY_POLICY, PolicyDocument=json.dumps(deny))
    ctx.on_cleanup(lambda n=denied["name"]: _drop(
        lambda: iam.delete_user_policy(UserName=n, PolicyName=_DENY_POLICY)))

    expected = (
        "AccessDenied",
        f"User: {denied['arn']} is not authorized to perform: s3:ListAllMyBuckets "
        "with an explicit deny in an identity-based policy",
    )
    got_session = _until_refused(ctx, denied["session_s3"].list_buckets, "ListBuckets with the session")
    assert got_session == expected, f"session refusal {got_session!r}, expected {expected!r}"
    got_key = _refusal(denied["key_s3"].list_buckets)
    assert got_key == expected, f"long-term key refusal {got_key!r}, expected {expected!r}"

    names = {
        name
        for page in iam.get_paginator("list_user_policies").paginate(UserName=denied["name"])
        for name in page["PolicyNames"]
    }
    assert names == {_ALLOW_POLICY, _DENY_POLICY}, f"the user's inline policies read back as {sorted(names)!r}"
    still = denied["session"].get_caller_identity()
    assert still["Arn"] == denied["arn"], "the refused session no longer authenticates as its user"

    served = twin["session_s3"].list_buckets()
    assert "Buckets" in served and served["Owner"]["ID"], "the twin session lost ListBuckets"
    twin_key = twin["key_s3"].list_buckets()
    assert twin_key["Owner"]["ID"] == served["Owner"]["ID"], "the twin's key and session name other owners"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
