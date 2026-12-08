"""create-segment-snapshot-rejects-a-role-that-does-not-trust-the-service."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-segment-snapshot-rejects-a-role-that-does-not-trust-the-service'
GROUP = 'segments'
SERVICES = ['customer-profiles']

_POLICY = "snapshot-destination-access"
_SNAPSHOT_ID = re.compile(r"^[a-f0-9]{32}$")
_REFUSAL = ("BadRequestException", "Failed to assume the provided role")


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _empty_and_delete_bucket(s3, bucket):
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return [o["Key"] for page in pages for o in page.get("Contents", [])]


def _wait_terminal(cp, domain, segment, sid, budget_s):
    """Poll GetSegmentSnapshot until it leaves IN_PROGRESS; return the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = cp.get_segment_snapshot(DomainName=domain, SegmentDefinitionName=segment, SnapshotId=sid)
        if got["Status"] in ("COMPLETED", "FAILED"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"snapshot still {got['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateSegmentSnapshot refuses a role the Customer Profiles principal cannot assume and writes
    nothing; once the role trusts that principal, the identical request exports the matching profile.
    """
    cp = ctx.client("customer-profiles")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-cptrust-")
    location = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    s3.create_bucket(Bucket=bucket, **(location if ctx.region != "us-east-1" else {}))
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-behav-cptrust-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("ec2.amazonaws.com"),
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

    domain = ctx.unique_name("sim2real-behav-cptrust-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))
    token = "Jane"
    member = cp.create_profile(DomainName=domain, FirstName=token, LastName="Doe")["ProfileId"]
    segment = ctx.unique_name("sim2real-seg-")
    cp.create_segment_definition(
        DomainName=domain, SegmentDefinitionName=segment, DisplayName="first name segment",
        SegmentGroups={"Groups": [{"Dimensions": [{"ProfileAttributes": {"FirstName": {
            "DimensionType": "INCLUSIVE", "Values": [token]}}}], "Type": "ALL"}], "Include": "ALL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        "ResourceNotFoundException"))

    request = {"DomainName": domain, "SegmentDefinitionName": segment, "DataFormat": "CSV",
               "RoleArn": role_arn, "DestinationUri": f"s3://{bucket}/exports/"}
    got = _refusal(lambda: cp.create_segment_snapshot(**request))
    assert got == _REFUSAL, f"a role trusting only another service gave {got!r}, expected {_REFUSAL!r}"
    assert _keys(s3, bucket) == [], f"the refused snapshot still wrote {_keys(s3, bucket)!r}"

    iam.update_assume_role_policy(RoleName=role, PolicyDocument=_trust("profile.amazonaws.com"))
    # The trust change is refused the same way until IAM propagates it: a bounded retry.
    for attempt in range(8):
        try:
            sid = cp.create_segment_snapshot(**request)["SnapshotId"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _REFUSAL:
                raise
            time.sleep(2 * 2 ** min(attempt, 3))
    else:
        raise AssertionError("the request was still refused after the role came to trust the service")
    assert _SNAPSHOT_ID.match(sid), f"CreateSegmentSnapshot returned SnapshotId {sid!r}, not 32 hex"
    budget = max(60.0, min(600.0, ctx.time_left() - 90))
    ctx.on_cleanup(lambda s=sid: _wait_terminal(cp, domain, segment, s, budget))
    done = _wait_terminal(cp, domain, segment, sid, budget)
    assert (done["Status"], done["DataFormat"]) == ("COMPLETED", "CSV"), (
        f"the restored request's snapshot reads {done['Status']!r}/{done['DataFormat']!r}")
    rows, headers = [], []
    for key in (k for k in _keys(s3, bucket) if k.startswith("exports/") and k.endswith(".csv")):
        reader = csv.DictReader(io.StringIO(s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()))
        headers.append(reader.fieldnames)
        rows += [(r.get("ProfileId"), r.get("FirstName")) for r in reader]
    assert rows == [(member, token)], (
        f"the CSV export held {rows!r} under headers {headers!r}, expected only the matching profile")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
