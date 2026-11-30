"""access-point-and-bucket-policy-allow-combinations-for-a-role-session."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-and-bucket-policy-allow-combinations-for-a-role-session"
GROUP = "overly-permissive"
SERVICES = ["s3control"]

SESSION = "sim2real-behav-apcombo"
_PACE_S = 2
_POLL_S = 150.0
_STREAK = 3
_PROPAGATION = frozenset({"InvalidAccessKeyId", "InvalidToken", "ExpiredToken"})

# Each variant owns one key prefix; which policy grants the role GetObject on that prefix through
# the access point is the variant. "delegate" is the bucket statement that hands access point
# requests of the account to the access point policy (s3:DataAccessPointAccount).
#   variant: (bucket policy grant, access point policy grant)
_GRANTS = {
    "a": ("role", "role"),
    "b": (None, "role"),
    "c": ("role", None),
    "d": ("delegate", "role"),
    "e": (None, None),
}
# (variant, path, expected): path "ap" reads through the access point ARN, "bucket" by bucket name.
# A refusal names the resource of the policy that withheld the read: the access point's object
# ("ap") or the bucket's object ("bucket").
_PROBES = [
    ("a", "ap", "allowed"),
    ("b", "ap", "denied:bucket"),
    ("b", "bucket", "denied:bucket"),
    ("c", "ap", "denied:ap"),
    ("c", "bucket", "allowed"),
    ("d", "ap", "allowed"),
    ("e", "ap", "denied:bucket"),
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
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A role session with no identity policy reads through an access point only when both the
    access point policy and the bucket policy allow it, or the bucket delegates to the account's
    access points; one policy alone leaves GetObject AccessDenied with its exact message.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html
    """
    account = ctx.account
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-apcombo-")
    _make_bucket(ctx, s3, bucket)
    bodies = {}
    for variant in _GRANTS:
        time.sleep(_PACE_S)  # pacing between mutating calls
        bodies[variant] = f"object of variant {variant}\n".encode()
        s3.put_object(Bucket=bucket, Key=f"{variant}/obj.txt", Body=bodies[variant])

    time.sleep(_PACE_S)
    role_name = ctx.unique_name("sim2real-behav-apcombo-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    session_arn = f"arn:aws:sts::{account}:assumed-role/{role_name}/{SESSION}"

    time.sleep(_PACE_S)
    ap_name = ctx.unique_name("sim2real-behav-apcombo-ap-")
    ap_arn = s3c.create_access_point(
        AccountId=account, Name=ap_name, Bucket=bucket)["AccessPointArn"]
    ctx.on_cleanup(_teardown(lambda: s3c.delete_access_point(AccountId=account, Name=ap_name),
                             "NoSuchAccessPoint"))

    # Every grant names the role (or, for the delegation, the account's access points), never an
    # anonymous caller, and each is scoped to its own variant's prefix.
    bucket_statements = []
    ap_statements = []
    for variant, (on_bucket, on_ap) in _GRANTS.items():
        if on_bucket == "role":
            bucket_statements.append({
                "Sid": f"Bucket{variant.upper()}", "Effect": "Allow",
                "Principal": {"AWS": role_arn}, "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/{variant}/*"})
        elif on_bucket == "delegate":
            bucket_statements.append({
                "Sid": f"Delegate{variant.upper()}", "Effect": "Allow",
                "Principal": {"AWS": "*"}, "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/{variant}/*",
                "Condition": {"StringEquals": {"s3:DataAccessPointAccount": account}}})
        if on_ap == "role":
            ap_statements.append({
                "Sid": f"Point{variant.upper()}", "Effect": "Allow",
                "Principal": {"AWS": role_arn}, "Action": "s3:GetObject",
                "Resource": f"{ap_arn}/object/{variant}/*"})

    time.sleep(_PACE_S)
    bucket_policy = json.dumps({"Version": "2012-10-17", "Statement": bucket_statements})
    _put_with_principal_retry(
        ctx, lambda: s3.put_bucket_policy(Bucket=bucket, Policy=bucket_policy))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_policy(Bucket=bucket),
                             "NoSuchBucket", "NoSuchBucketPolicy"))
    time.sleep(_PACE_S)
    _put_with_principal_retry(ctx, lambda: s3c.put_access_point_policy(
        AccountId=account, Name=ap_name,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": ap_statements})))
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point_policy(AccountId=account, Name=ap_name),
        "NoSuchAccessPoint", "NoSuchAccessPointPolicy"))

    reader = ctx.client("s3", creds=_assume(ctx, role_arn))

    def read(variant, path):
        target = ap_arn if path == "ap" else bucket
        return lambda: reader.get_object(Bucket=target, Key=f"{variant}/obj.txt")["Body"].read()

    # Both policies in force: variant a needs the access point policy, the direct read of c needs
    # the bucket policy, several times in a row.
    _await_streak(ctx, [read("a", "ap"), read("c", "bucket")], "both resource policies in effect")

    observed = {}
    for variant, path, expected in _PROBES:
        fn = read(variant, path)
        probe = _until_allowed if expected == "allowed" else _outcome
        observed[(variant, path)] = probe(ctx, fn)

    wrong = []
    for variant, path, expected in _PROBES:
        if expected == "allowed":
            want = ("OK", bodies[variant])
        else:
            resource = (f"{ap_arn}/object/{variant}/obj.txt" if expected == "denied:ap"
                        else f"arn:aws:s3:::{bucket}/{variant}/obj.txt")
            want = ("AccessDenied", _no_grant_message(session_arn, resource))
        if observed[(variant, path)] != want:
            got = repr(observed[(variant, path)]).replace(session_arn, "<session>")
            got = got.replace(ap_arn, "<ap>").replace(f"arn:aws:s3:::{bucket}", "<bucket>")
            wrong.append(f"{variant} via {path}: got {got}")
    # Only the mismatches, with the ARNs abbreviated, so every one fits the report.
    assert not wrong, "; ".join(wrong)


def _no_grant_message(session_arn, resource):
    """S3's AccessDenied wording when neither an identity nor a resource policy allows GetObject."""
    return (f"User: {session_arn} is not authorized to perform: s3:GetObject on resource: "
            f"\"{resource}\" because no identity-based policy allows the s3:GetObject action")


def _make_bucket(ctx, s3, name):
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    time.sleep(_PACE_S)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(s3, name):
    """Delete every object, then the bucket; only NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _out_of_time(ctx):
    left = ctx.time_left()
    return left is not None and left <= 6.0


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


def _until_allowed(ctx, fn, cap_s=60.0):
    """_outcome(fn), retried on AccessDenied every 2 s until it succeeds or cap_s passes."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        got = _outcome(ctx, fn)
        if got[0] != "AccessDenied" or time.monotonic() >= deadline:
            if got[0] == "AccessDenied" and _out_of_time(ctx):
                raise TimeoutError("an allowed read: the run budget ended first; not graded")
            return got
        time.sleep(2)


def _await_streak(ctx, fns, what):
    """Wait until every fn succeeds _STREAK times in a row."""
    deadline = time.monotonic() + _budget(ctx, _POLL_S)
    streak, last = 0, None
    while streak < _STREAK:
        last = [_outcome(ctx, fn)[0] for fn in fns]
        streak = streak + 1 if all(code == "OK" for code in last) else 0
        if streak >= _STREAK:
            return
        if time.monotonic() >= deadline:
            if _out_of_time(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {_POLL_S}s; last outcomes {last!r}")
        time.sleep(2)


def _put_with_principal_retry(ctx, put):
    """A policy naming a role created moments ago can be refused until IAM publishes the role."""
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        try:
            return put()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MalformedPolicy" or time.monotonic() >= deadline:
                raise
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
