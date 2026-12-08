"""segment-snapshot-exports-the-member-profile-to-the-destination."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'segment-snapshot-exports-the-member-profile-to-the-destination'
GROUP = 'segments'
SERVICES = ['customer-profiles']

_SNAPSHOT_ID = re.compile(r"^[a-f0-9]{32}$")
_POLICY = "segment-export-writes"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket):
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _snapshot_status(cp, domain, segment, sid, budget_s):
    """Poll GetSegmentSnapshot until it leaves IN_PROGRESS; return the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cp.get_segment_snapshot(DomainName=domain, SegmentDefinitionName=segment, SnapshotId=sid)
        if got["Status"] in ("COMPLETED", "FAILED"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot still {got['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A segment snapshot to the caller's bucket completes, echoes its settings, and its JSONL
    export holds exactly the profile the segment matches.
    """
    cp = ctx.client("customer-profiles")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-cpsnap-")
    location = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    s3.create_bucket(Bucket=bucket, **(location if ctx.region != "us-east-1" else {}))
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-behav-cpsnap-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "profile.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload", "s3:GetObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))

    domain = ctx.unique_name("sim2real-behav-cpsnap-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    token = "Jane"
    member = cp.create_profile(DomainName=domain, FirstName=token, LastName="Doe")["ProfileId"]
    cp.create_profile(DomainName=domain, FirstName="John", LastName="Doe")
    segment = ctx.unique_name("sim2real-seg-")
    cp.create_segment_definition(
        DomainName=domain, SegmentDefinitionName=segment, DisplayName="first name segment",
        SegmentGroups={"Groups": [{"Dimensions": [{"ProfileAttributes": {"FirstName": {
            "DimensionType": "INCLUSIVE", "Values": [token]}}}], "Type": "ALL"}], "Include": "ALL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        "ResourceNotFoundException"))

    # A just-created role is refused until IAM propagates it: a bounded retry on that refusal.
    request = {"DomainName": domain, "SegmentDefinitionName": segment, "DataFormat": "JSONL",
               "RoleArn": role_arn, "DestinationUri": f"s3://{bucket}/exports/"}
    for attempt in range(8):
        try:
            sid = cp.create_segment_snapshot(**request)["SnapshotId"]
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") != "Failed to assume the provided role":
                raise
            time.sleep(2 * 2 ** min(attempt, 3))
    else:
        raise AssertionError("the service never assumed the role the check created for it")
    assert _SNAPSHOT_ID.match(sid), f"CreateSegmentSnapshot returned SnapshotId {sid!r}, not 32 hex"
    budget = max(60.0, min(600.0, ctx.time_left() - 90))
    ctx.on_cleanup(lambda s=sid: _snapshot_status(cp, domain, segment, s, budget))

    got = _snapshot_status(cp, domain, segment, sid, budget)
    seen = {k: got.get(k) for k in ("SnapshotId", "Status", "DataFormat", "RoleArn", "DestinationUri")}
    want = {"SnapshotId": sid, "Status": "COMPLETED", "DataFormat": "JSONL", "RoleArn": role_arn,
            "DestinationUri": f"s3://{bucket}/exports"}
    assert seen == want, f"GetSegmentSnapshot answered {seen!r}, expected {want!r}"

    exported = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="exports/"):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".jsonl"):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
                exported += [json.loads(line) for line in body.splitlines() if line.strip()]
    rows = [(r.get("ProfileId"), r.get("FirstName")) for r in exported]
    assert rows == [(member, token)], (
        f"the JSONL export under the destination held {rows!r}, expected only the matching profile")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
