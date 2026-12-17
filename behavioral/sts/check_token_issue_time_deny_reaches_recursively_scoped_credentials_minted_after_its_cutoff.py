"""token-issue-time-deny-reaches-recursively-scoped-credentials-minted-after-its-cutoff."""
from __future__ import annotations

import datetime as dt
import json
import re
import time
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "token-issue-time-deny-reaches-recursively-scoped-credentials-minted-after-its-cutoff"
GROUP = "session-revocation"
SERVICES = ["sts"]

_PARENT_S = 3600
_FIRST_LAYER_S = 1800
_SECOND_LAYER_S = 900
_FRESH_S = 900
_PROPAGATION = ("AccessDenied", "InvalidClientTokenId")
_WORK_POLICY = "scoped-work"
_REVOKE_POLICY = "revoke-before-cutoff"


def _authorization_details(message: str) -> tuple[str, str]:
    """The console link and per-request authorization id AWS appends to a refusal; the link must
    end in that id."""
    auth_id = message.rsplit(" ", 1)[-1]
    assert re.fullmatch(r"[a-z0-9]{8,64}", auth_id), f"authorization id of length {len(auth_id)}"
    link = re.search(r" Go to (https://\S+) for complete details", message)
    assert link and link.group(1).endswith(f"/authorization-details/{auth_id}"), (
        "the refusal names no console link ending in its own authorization id"
    )
    return link.group(1), auth_id


def _drop(fn) -> None:
    """Run a delete; only NoSuchEntity means the thing is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _session_client(ctx, service: str, creds: dict):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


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
    """Call ``fn`` until it is refused with AccessDenied, which a policy change reaches in time."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still served after the Deny was attached")
        time.sleep(1.0)


def _server_time_past(ctx, sts, instant: dt.datetime) -> dt.datetime:
    """Read STS's own Date header until it is later than ``instant``."""
    deadline = time.monotonic() + _budget(ctx, 30.0)
    while True:
        headers = sts.get_caller_identity()["ResponseMetadata"]["HTTPHeaders"]
        now = parsedate_to_datetime(headers["date"])
        if now > instant:
            return now
        if time.monotonic() > deadline:
            raise AssertionError(f"the server clock read {now.isoformat()} and never passed {instant.isoformat()}")
        time.sleep(1.0)


def _issued(creds: dict, duration_s: int) -> dt.datetime:
    return creds["Expiration"] - dt.timedelta(seconds=duration_s)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on aws:TokenIssueTime before a cutoff refuses a session and its scoped and recursively
    scoped credentials even when those were minted after the cutoff, since they keep the session's
    issue time, while a fresh session of the same role issued after the cutoff is still served.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role_name = ctx.unique_name("sim2real-behav-tit-")
    session_name = ctx.unique_name("sim2real-tit-sess-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=role_name: _drop(lambda: iam.delete_role(RoleName=n)))

    work = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:GetRole", "Resource": role_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=_WORK_POLICY, PolicyDocument=json.dumps(work))
    ctx.on_cleanup(lambda n=role_name: _drop(
        lambda: iam.delete_role_policy(RoleName=n, PolicyName=_WORK_POLICY)))

    parent = _until_served(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=_PARENT_S,
    ), "AssumeRole on the new role")
    session_arn = parent["AssumedRoleUser"]["Arn"]
    a_creds = parent["Credentials"]
    a_sts = _session_client(ctx, "sts", a_creds)
    a_iam = _session_client(ctx, "iam", a_creds)
    got = _until_served(ctx, lambda: a_iam.get_role(RoleName=role_name), "GetRole by the parent session")
    assert got["Role"]["RoleName"] == role_name, f"GetRole named {got['Role']['RoleName']!r}"

    # The cutoff sits strictly after the parent session's issue second, on STS's own clock.
    cutoff = _issued(a_creds, _PARENT_S).replace(microsecond=0) + dt.timedelta(seconds=2)
    _server_time_past(ctx, a_sts, cutoff)

    layer = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": ["iam:GetRole", "sts:GetScopedCredentials"], "Resource": "*",
        }],
    }
    first = _until_served(ctx, lambda: a_sts.get_scoped_credentials(
        Policy=json.dumps(layer), DurationSeconds=_FIRST_LAYER_S,
    ), "GetScopedCredentials on the parent session")
    b_creds = first["Credentials"]
    b_sts = _session_client(ctx, "sts", b_creds)
    second = _until_served(ctx, lambda: b_sts.get_scoped_credentials(
        Policy=json.dumps(layer), DurationSeconds=_SECOND_LAYER_S,
    ), "GetScopedCredentials on the scoped credentials")
    c_creds = second["Credentials"]
    assert second["ScopedPoliciesCount"] == 2, (
        f"the recursive call reports ScopedPoliciesCount {second['ScopedPoliciesCount']!r}, expected 2"
    )
    assert second["SessionInfo"]["Arn"] == session_arn, "the recursive layer changed the session ARN"

    fresh = _until_served(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=_FRESH_S,
    ), "AssumeRole for the fresh session")
    d_creds = fresh["Credentials"]

    for label, creds, duration in (("first layer", b_creds, _FIRST_LAYER_S),
                                   ("second layer", c_creds, _SECOND_LAYER_S),
                                   ("fresh session", d_creds, _FRESH_S)):
        issued = _issued(creds, duration)
        assert issued >= cutoff, (
            f"the {label} was minted at {issued.isoformat()}, not after the cutoff {cutoff.isoformat()}"
        )

    b_iam = _session_client(ctx, "iam", b_creds)
    c_iam = _session_client(ctx, "iam", c_creds)
    d_iam = _session_client(ctx, "iam", d_creds)
    for label, client in (("first layer", b_iam), ("second layer", c_iam), ("fresh session", d_iam)):
        seen = _until_served(ctx, lambda c=client: c.get_role(RoleName=role_name), f"GetRole by the {label}")
        assert seen["Role"]["Arn"] == role_arn, f"GetRole by the {label} returned another role"

    revoke = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": "iam:GetRole",
            "Resource": role_arn,
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")}},
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=_REVOKE_POLICY, PolicyDocument=json.dumps(revoke))
    ctx.on_cleanup(lambda n=role_name: _drop(
        lambda: iam.delete_role_policy(RoleName=n, PolicyName=_REVOKE_POLICY)))

    base = (
        f"User: {session_arn} is not authorized to perform: iam:GetRole on resource: role {role_name} "
        "with an explicit deny in an identity-based policy"
    )
    for label, client in (("parent session", a_iam), ("first layer", b_iam), ("second layer", c_iam)):
        got = _until_refused(ctx, lambda c=client: c.get_role(RoleName=role_name), f"GetRole by the {label}")
        link, auth_id = _authorization_details(got[1])
        expected = (
            f"{base}. Go to {link} for complete details, or call the GetRequestAuthorizationDetails "
            f"API with the following authorization id: {auth_id}"
        )
        assert got == ("AccessDenied", expected), f"{label} refusal {got!r}, expected {expected!r}"

    still = d_iam.get_role(RoleName=role_name)
    assert still["Role"]["Arn"] == role_arn, "the session issued after the cutoff lost GetRole"
    attached = iam.get_role_policy(RoleName=role_name, PolicyName=_REVOKE_POLICY)["PolicyDocument"]
    assert attached["Statement"][0]["Effect"] == "Deny", f"the revoke policy reads back as {attached!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
