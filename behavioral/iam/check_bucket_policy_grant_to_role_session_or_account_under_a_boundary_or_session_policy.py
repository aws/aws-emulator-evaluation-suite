"""bucket-policy-grant-to-role-session-or-account-under-a-boundary-or-session-policy."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-grant-to-role-session-or-account-under-a-boundary-or-session-policy"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_STREAK = 3
_SETTLE_S = 150.0
_RETRY_CODES = frozenset({"InvalidClientTokenId", "InvalidAccessKeyId", "ExpiredToken"})
_KEY = "data.txt"
_BODY = b"bucket-policy-grant-payload"
_SESSION = "sim2real-behav-grantlimit"

# What GetObject answers for each (limit on the caller, principal form the bucket policy grants).
# "allowed" or the policy type S3 names as withholding the action.
_EXPECTED = {
    ("boundary", "role"): "permissions boundary",
    ("boundary", "session"): "allowed",
    ("boundary", "account"): "identity-based policy",
    ("session-policy", "role"): "session policy",
    ("session-policy", "session"): "allowed",
    ("session-policy", "account"): "identity-based policy",
}
_FORMS = ("role", "session", "account")
_LIMITS = ("boundary", "session-policy")
_SQS_ONLY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sqs:*", "Resource": "*"}],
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
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A same-account bucket grant to a session's own ARN admits it although its boundary or session
    policy allows nothing on S3; a grant to its role is refused naming that limit, and one to the
    account is refused naming the identity-based policy, as an account grant delegates to IAM.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-grantlimit-")
    _make_bucket(ctx, s3, bucket)
    _paced(lambda: s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY))
    for flip in (0, 1):
        _paced(lambda f=flip: s3.put_object(Bucket=bucket, Key=f"marker-{f}", Body=b"marker"))

    boundary_arn = _make_policy(ctx, iam, ctx.unique_name("sim2real-behav-grantlimit-bnd-"))
    roles = {
        "boundary": _make_role(ctx, iam, account, "bnd", boundary_arn),
        "session-policy": _make_role(ctx, iam, account, "sp", None),
        "observer": _make_role(ctx, iam, account, "obs", None),
    }
    observer_name = roles["observer"].split("/")[-1]
    marker_read = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/marker-*",
            }
        ],
    }
    _paced(
        lambda: iam.put_role_policy(
            RoleName=observer_name, PolicyName="markers", PolicyDocument=json.dumps(marker_read)
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(
                lambda: iam.delete_role_policy(RoleName=observer_name, PolicyName="markers")
            ),
            "NoSuchEntity",
        )
    )
    clients = {
        "boundary": ctx.client("s3", creds=_assume(ctx, roles["boundary"], None)),
        "session-policy": ctx.client("s3", creds=_assume(ctx, roles["session-policy"], _SQS_ONLY)),
        "observer": ctx.client("s3", creds=_assume(ctx, roles["observer"], None)),
    }
    session_arn = {
        limit: f"arn:aws:sts::{account}:assumed-role/{roles[limit].split('/')[-1]}/{_SESSION}"
        for limit in _LIMITS
    }

    observer = clients["observer"]
    _await(ctx, lambda: _read(observer, bucket, "marker-0") == ("OK", None), "observer reads")
    observed: dict = {}
    for n, form in enumerate(_FORMS):
        flip = n % 2
        if form == "role":
            grantee = {"AWS": [roles[limit] for limit in _LIMITS]}
        elif form == "session":
            grantee = {"AWS": [session_arn[limit] for limit in _LIMITS]}
        else:
            grantee = {"AWS": f"arn:aws:iam::{account}:root"}
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "Subject",
                    "Effect": "Allow",
                    "Principal": grantee,
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/{_KEY}",
                },
                {
                    "Sid": "Marker",
                    "Effect": "Deny",
                    "Principal": {"AWS": roles["observer"]},
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/marker-{flip}",
                },
            ],
        }
        _paced(lambda d=doc: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(d)))
        _await_marker(ctx, observer, bucket, form, flip)
        for limit in _LIMITS:
            observed[(limit, form)] = _settled(ctx, lambda c=clients[limit]: _read(c, bucket))

    want = {}
    for (limit, form), verdict in _EXPECTED.items():
        if verdict == "allowed":
            want[(limit, form)] = ("OK", None)
        else:
            want[(limit, form)] = ("AccessDenied", _denied(session_arn[limit], bucket, verdict))
    mismatched = {k: observed[k] for k in want if observed[k] != want[k]}
    assert not mismatched, (
        f"GetObject outcomes differ from the expected ones for {sorted(mismatched)!r}; "
        f"every observation: {observed!r}"
    )


def _denied(caller_arn: str, bucket: str, policy_type: str) -> str:
    """S3's AccessDenied message when no policy of ``policy_type`` allows the read."""
    return (
        f"User: {caller_arn} is not authorized to perform: s3:GetObject on resource: "
        f'"arn:aws:s3:::{bucket}/{_KEY}" because no {policy_type} allows the s3:GetObject action'
    )


def _paced(call):
    """A mutating call, spaced from the previous one."""
    time.sleep(_PACE_S)
    return call()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    span = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    return time.monotonic() + span


def _read(client, bucket: str, key: str = _KEY):
    """("OK", None) when the object's bytes come back, else (error code, message)."""
    try:
        body = client.get_object(Bucket=bucket, Key=key)["Body"].read()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), _plain(err.get("Message"))
    return ("OK", None) if key != _KEY or body == _BODY else ("OK-wrong-body", body[:64])


def _settled(ctx, probe):
    """The outcome ``probe`` gives on several consecutive reads; fresh-credential codes repeat."""
    end = _deadline(ctx, _SETTLE_S)
    seen = []
    while True:
        got = probe()
        if got[0] not in _RETRY_CODES:
            seen.append(got)
            if len(seen) >= _STREAK and len(set(seen[-_STREAK:])) == 1:
                return got
        if time.monotonic() >= end:
            raise AssertionError(f"no stable outcome within {_SETTLE_S}s; reads {seen[-8:]!r}")
        time.sleep(2)


def _await(ctx, ready, what: str) -> None:
    end = _deadline(ctx, _SETTLE_S)
    while not ready():
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached within {_SETTLE_S}s")
        time.sleep(2)


def _await_marker(ctx, observer, bucket: str, form: str, flip: int):
    """Wait until the bucket policy for ``form`` is in effect, as the observer's markers show.

    The marker this version denies is refused and the other one served, several times in a row.
    """
    end = _deadline(ctx, _SETTLE_S)
    streak, last = 0, None
    while streak < _STREAK:
        last = (
            _read(observer, bucket, f"marker-{flip}")[0],
            _read(observer, bucket, f"marker-{1 - flip}")[0],
        )
        streak = streak + 1 if last == ("AccessDenied", "OK") else 0
        if streak >= _STREAK:
            return
        if time.monotonic() >= end:
            raise AssertionError(
                f"bucket policy for {form!r} not in effect within {_SETTLE_S}s; last {last!r}"
            )
        time.sleep(2)


def _make_bucket(ctx, s3, name: str) -> None:
    spec = {"Bucket": name}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    _paced(lambda: s3.create_bucket(**spec))

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                _paced(lambda k=obj["Key"]: s3.delete_object(Bucket=name, Key=k))
        _paced(lambda: s3.delete_bucket(Bucket=name))

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    _paced(
        lambda: s3.put_bucket_tagging(
            Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
        )
    )


def _make_policy(ctx, iam, name: str) -> str:
    arn = _paced(
        lambda: iam.create_policy(
            PolicyName=name,
            PolicyDocument=json.dumps(_SQS_ONLY),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )["Policy"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_policy(PolicyArn=arn)), "NoSuchEntity")
    )
    return arn


def _make_role(ctx, iam, account: str, label: str, boundary) -> str:
    name = ctx.unique_name(f"sim2real-behav-grantlimit-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    spec = {
        "RoleName": name,
        "AssumeRolePolicyDocument": json.dumps(trust),
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if boundary:
        spec["PermissionsBoundary"] = boundary
    arn = _paced(lambda: iam.create_role(**spec))["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_role(RoleName=name)), "NoSuchEntity")
    )
    return arn


def _assume(ctx, role_arn: str, session_policy):
    """Session credentials for ``role_arn``; a new role is retried until STS accepts it."""
    sts = ctx.client("sts")
    spec = {"RoleArn": role_arn, "RoleSessionName": _SESSION}
    if session_policy is not None:
        spec["Policy"] = json.dumps(session_policy)
    end = _deadline(ctx, 90.0)
    while True:
        try:
            got = sts.assume_role(**spec)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= end:
                raise
            time.sleep(2)
    return {
        "aws_access_key_id": got["AccessKeyId"],
        "aws_secret_access_key": got["SecretAccessKey"],
        "aws_session_token": got["SessionToken"],
    }


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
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
