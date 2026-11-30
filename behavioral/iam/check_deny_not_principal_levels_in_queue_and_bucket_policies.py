"""deny-not-principal-levels-in-queue-and-bucket-policies."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deny-not-principal-levels-in-queue-and-bucket-policies"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_STREAK = 3
_WAIT_S = 180.0
_RETRY_CODES = frozenset({"InvalidClientTokenId", "InvalidAccessKeyId", "ExpiredToken"})
_KEY = "data.txt"
_SESSION = "sim2real-behav-notprincipal"

# Each version of the queue and bucket policies: the levels its Deny + NotPrincipal names
# (None: no Deny statement), and whether the role session and the IAM user are then allowed by
# SQS and by S3. SQS exempts a caller only when the account is named too; S3 exempts a session
# whose role and session are named, and a user named alone.
_VERSIONS = [
    ("none", None, {"session": (True, True), "user": (True, True)}),
    ("account+role", ("account", "role"), {"session": (False, False), "user": (False, False)}),
    ("account+session", ("account", "session"), {"session": (False, False), "user": (False, False)}),
    ("role+session", ("role", "session"), {"session": (False, True), "user": (False, False)}),
    ("session", ("session",), {"session": (False, False), "user": (False, False)}),
    ("account+role+session", ("account", "role", "session"),
     {"session": (True, True), "user": (False, False)}),
    ("user", ("user",), {"session": (False, False), "user": (False, True)}),
    ("account+user", ("account", "user"), {"session": (False, False), "user": (True, True)}),
]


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
    """A Deny with NotPrincipal exempts a caller from a queue policy only when it also names the
    caller's account, but from a bucket policy when it names a session with its role, or a user
    alone, so the same NotPrincipal list denies on SQS what S3 allows.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    s3 = ctx.client("s3")

    queue_name = ctx.unique_name("sim2real-behav-notprincipal-")
    url = _paced(lambda: sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK}))[
        "QueueUrl"
    ]
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(lambda: sqs.delete_queue(QueueUrl=url)),
            "AWS.SimpleQueueService.NonExistentQueue",
        )
    )
    queue_arn = f"arn:aws:sqs:{ctx.region}:{account}:{queue_name}"

    bucket = ctx.unique_name("sim2real-behav-notprincipal-")
    _make_bucket(ctx, s3, bucket)
    for key in (_KEY, "marker-0", "marker-1"):
        _paced(lambda k=key: s3.put_object(Bucket=bucket, Key=k, Body=b"not-principal"))

    allow = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "sqs:GetQueueAttributes",
                    "sqs:ListQueueTags",
                    "sqs:ListDeadLetterSourceQueues",
                ],
                "Resource": queue_arn,
            },
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    role_name, role_arn = _make_role(ctx, iam, account, allow)
    session_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{_SESSION}"
    user_arn, user_creds = _make_user(ctx, iam, allow)
    session_creds = _assume(ctx, role_arn)
    callers = {
        "session": (
            session_arn,
            ctx.client("sqs", creds=session_creds),
            ctx.client("s3", creds=session_creds),
        ),
        "user": (user_arn, ctx.client("sqs", creds=user_creds), ctx.client("s3", creds=user_creds)),
    }
    names = {
        "account": f"arn:aws:iam::{account}:root",
        "role": role_arn,
        "session": session_arn,
        "user": user_arn,
    }

    # Both principals' identity policies in effect before any policy version is read.
    for who, (_, q, b) in callers.items():
        _await(ctx, lambda q=q: _send(q, url) == ("OK", None), f"{who} GetQueueAttributes allowed")
        _await(ctx, lambda b=b: _read(b, bucket, _KEY) == ("OK", None), f"{who} GetObject allowed")

    observed: dict = {}
    for n, (label, levels, _) in enumerate(_VERSIONS):
        flip = n % 2
        queue_doc, bucket_doc = _documents(levels, names, queue_arn, bucket, role_arn, flip)
        _paced(
            lambda d=queue_doc: sqs.set_queue_attributes(
                QueueUrl=url, Attributes={"Policy": json.dumps(d)}
            )
        )
        _paced(lambda d=bucket_doc: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(d)))
        _, sq, sb = callers["session"]
        _await_version(ctx, sq, sb, url, bucket, flip, label)
        for who, (_, q, b) in callers.items():
            observed[(label, who, "sqs")] = _settled(ctx, lambda q=q: _send(q, url))
            observed[(label, who, "s3")] = _settled(ctx, lambda b=b: _read(b, bucket, _KEY))

    want = {}
    for label, _, allowed in _VERSIONS:
        for who, (arn, _, _) in callers.items():
            by_sqs, by_s3 = allowed[who]
            want[(label, who, "sqs")] = (
                ("OK", None) if by_sqs else ("AccessDenied", _sqs_denied(arn, queue_arn))
            )
            want[(label, who, "s3")] = (
                ("OK", None) if by_s3 else ("AccessDenied", _s3_denied(arn, bucket))
            )
    differ = sorted(k for k in want if observed[k] != want[k])
    # Only the mismatches, each as allowed or the refusal's wording with the ARNs abbreviated.
    abbreviations = {arn: f"<{who}>" for who, (arn, _, _) in callers.items()}
    abbreviations.update({queue_arn: "<queue>", f"arn:aws:s3:::{bucket}": "<bucket>"})
    assert not differ, "; ".join(f"{'/'.join(k)}: got {_short(observed[k], abbreviations)}" for k in differ)


def _short(outcome, abbreviations):
    """An outcome as "allowed", or its code and message with the named ARNs abbreviated."""
    if outcome == ("OK", None):
        return "allowed"
    text = f"{outcome[0]} {outcome[1]}"
    for arn, short in abbreviations.items():
        text = text.replace(arn, short)
    return text


def _documents(levels, names, queue_arn, bucket, role_arn, flip):
    """The queue and bucket policies of one version, its Deny + NotPrincipal and a sentinel.

    The sentinel Deny on the role alternates between two reads, to show the version took effect.
    """
    queue_marker = ("sqs:ListQueueTags", "sqs:ListDeadLetterSourceQueues")[flip]
    queue = [
        {
            "Sid": "Sentinel",
            "Effect": "Deny",
            "Principal": {"AWS": role_arn},
            "Action": queue_marker,
            "Resource": queue_arn,
        }
    ]
    objects = [
        {
            "Sid": "Sentinel",
            "Effect": "Deny",
            "Principal": {"AWS": role_arn},
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/marker-{flip}",
        }
    ]
    if levels:
        exempt = {"AWS": [names[level] for level in levels]}
        queue.append(
            {
                "Sid": "Subject",
                "Effect": "Deny",
                "NotPrincipal": exempt,
                "Action": "sqs:GetQueueAttributes",
                "Resource": queue_arn,
            }
        )
        objects.append(
            {
                "Sid": "Subject",
                "Effect": "Deny",
                "NotPrincipal": exempt,
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/{_KEY}",
            }
        )
    return (
        {"Version": "2012-10-17", "Statement": queue},
        {"Version": "2012-10-17", "Statement": objects},
    )


def _sqs_denied(caller_arn: str, queue_arn: str) -> str:
    return (
        f"User: {caller_arn} is not authorized to perform: sqs:getqueueattributes on resource: "
        f"{queue_arn} with an explicit deny in a resource-based policy"
    )


def _s3_denied(caller_arn: str, bucket: str) -> str:
    return (
        f"User: {caller_arn} is not authorized to perform: s3:GetObject on resource: "
        f'"arn:aws:s3:::{bucket}/{_KEY}" with an explicit deny in a resource-based policy'
    )


def _paced(call):
    """A mutating call, spaced from the previous one."""
    time.sleep(_PACE_S)
    return call()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    span = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    return time.monotonic() + span


def _outcome(fn):
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), _plain(err.get("Message"))
    return "OK", None


def _send(client, url):
    """GetQueueAttributes, the queue action the Deny statement covers."""
    return _outcome(lambda: client.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"]))


def _read(client, bucket, key):
    return _outcome(lambda: client.get_object(Bucket=bucket, Key=key)["Body"].read())


def _await(ctx, ready, what: str) -> None:
    end = _deadline(ctx, _WAIT_S)
    while not ready():
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached within {_WAIT_S}s")
        time.sleep(2)


def _settled(ctx, probe):
    """The outcome ``probe`` gives on several consecutive reads; fresh-credential codes repeat."""
    end = _deadline(ctx, _WAIT_S)
    seen = []
    while True:
        got = probe()
        if got[0] not in _RETRY_CODES:
            seen.append(got)
            if len(seen) >= _STREAK and len(set(seen[-_STREAK:])) == 1:
                return got
        if time.monotonic() >= end:
            raise AssertionError(f"no stable outcome within {_WAIT_S}s; reads {seen[-8:]!r}")
        time.sleep(2)


def _await_version(ctx, sqs, s3, url, bucket, flip, label) -> None:
    """Wait until both policies of a version are in effect for the role's session.

    The sentinel read this version denies is refused and the other one served, several times.
    """
    reads = (
        lambda: sqs.list_queue_tags(QueueUrl=url),
        lambda: sqs.list_dead_letter_source_queues(QueueUrl=url),
    )
    end = _deadline(ctx, _WAIT_S)
    streak, last = 0, None
    while streak < _STREAK:
        last = (
            _outcome(reads[flip])[0],
            _outcome(reads[1 - flip])[0],
            _read(s3, bucket, f"marker-{flip}")[0],
            _read(s3, bucket, f"marker-{1 - flip}")[0],
        )
        streak = streak + 1 if last == ("AccessDenied", "OK", "AccessDenied", "OK") else 0
        if streak >= _STREAK:
            return
        if time.monotonic() >= end:
            raise AssertionError(
                f"policy version {label!r} not in effect within {_WAIT_S}s; last {last!r}"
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


def _make_role(ctx, iam, account: str, policy: dict):
    name = ctx.unique_name("sim2real-behav-notprincipal-role-")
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
    arn = _paced(
        lambda: iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_role(RoleName=name)), "NoSuchEntity")
    )
    _paced(
        lambda: iam.put_role_policy(
            RoleName=name, PolicyName="allow", PolicyDocument=json.dumps(policy)
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(lambda: iam.delete_role_policy(RoleName=name, PolicyName="allow")),
            "NoSuchEntity",
        )
    )
    return name, arn


def _make_user(ctx, iam, policy: dict):
    """An IAM user with ``policy`` and one access key: (ARN, creds) once STS accepts the key."""
    name = ctx.unique_name("sim2real-behav-notprincipal-user-")
    arn = _paced(
        lambda: iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    )["User"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_user(UserName=name)), "NoSuchEntity")
    )
    _paced(
        lambda: iam.put_user_policy(
            UserName=name, PolicyName="allow", PolicyDocument=json.dumps(policy)
        )
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(lambda: iam.delete_user_policy(UserName=name, PolicyName="allow")),
            "NoSuchEntity",
        )
    )
    key = _paced(lambda: iam.create_access_key(UserName=name))["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _paced(lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id)),
            "NoSuchEntity",
        )
    )
    creds = {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}
    sts = ctx.client("sts", creds=creds)
    _await(
        ctx,
        lambda: _outcome(sts.get_caller_identity) == ("OK", None),
        "the user's new key accepted",
    )
    return arn, creds


def _assume(ctx, role_arn: str):
    """Session credentials for ``role_arn``; a new role is retried until STS accepts it."""
    sts = ctx.client("sts")
    end = _deadline(ctx, 90.0)
    while True:
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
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
