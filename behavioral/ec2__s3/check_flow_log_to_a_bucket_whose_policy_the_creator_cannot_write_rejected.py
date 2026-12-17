"""flow-log-to-a-bucket-whose-policy-the-creator-cannot-write-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-to-a-bucket-whose-policy-the-creator-cannot-write-rejected"
GROUP = "flow-log-delivery-permissions"
SERVICES = ["ec2", "s3"]

_VPC_CIDR = "10.62.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, name: str) -> None:
    # S3 refuses a LocationConstraint naming us-east-1, the one Region created without it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})


def _empty_and_drop(s3, name: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket_policy(Bucket=name)
    s3.delete_bucket(Bucket=name)


def _deny_policy_writes(bucket: str) -> dict:
    """A statement refusing every principal s3:PutBucketPolicy on the bucket."""
    return {
        "Sid": "RefusePolicyWrites",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:PutBucketPolicy",
        "Resource": f"arn:aws:s3:::{bucket}",
    }


def _delivery_grants(ctx, bucket: str) -> list[dict]:
    """The log-delivery statements the bucket owner adds for flow logs of this account."""
    source = {"aws:SourceArn": f"arn:aws:logs:{ctx.region}:{ctx.account}:*"}
    return [
        {
            "Sid": "LogDeliveryWrite",
            "Effect": "Allow",
            "Principal": {"Service": "delivery.logs.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account, "s3:x-amz-acl": "bucket-owner-full-control"},
                "ArnLike": source,
            },
        },
        {
            "Sid": "LogDeliveryAclCheck",
            "Effect": "Allow",
            "Principal": {"Service": "delivery.logs.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnLike": source},
        },
    ]


def _statements(s3, bucket: str) -> list[dict]:
    return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]


def _flow_logs_to(ec2, vpc: str, bucket: str) -> list[dict]:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc]}]
    )
    return [
        f for page in pages for f in page["FlowLogs"]
        if f.get("LogDestination") == f"arn:aws:s3:::{bucket}"
    ]


def _create(ec2, vpc: str, bucket: str, tag: str) -> dict:
    return ec2.create_flow_logs(
        ResourceType="VPC",
        ResourceIds=[vpc],
        TrafficType="ALL",
        LogDestinationType="s3",
        LogDestination=f"arn:aws:s3:::{bucket}",
        TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": [{"Key": "sim2real", "Value": tag}]}],
    )


def _until(predicate, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        got = predicate()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A flow log to the creator's own bucket fails when the creator may not write its policy,
    unless the bucket owner already granted log delivery; that policy is then left as it was.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-permissions.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    tag = ctx.unique_name("sim2real-xsvc-fldeny-")

    vpc = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": tag}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned id {vpc!r}"

    bare = ctx.unique_name("sim2real-xsvc-flbare-").lower()
    granted = ctx.unique_name("sim2real-xsvc-flgrant-").lower()
    for name in (bare, granted):
        _make_bucket(ctx, s3, name)
        ctx.on_cleanup(_teardown(lambda b=name: _empty_and_drop(s3, b), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": tag}]})

    bare_policy = [_deny_policy_writes(bare)]
    granted_policy = [_deny_policy_writes(granted), *_delivery_grants(ctx, granted)]
    s3.put_bucket_policy(Bucket=bare, Policy=json.dumps({"Version": "2012-10-17", "Statement": bare_policy}))
    s3.put_bucket_policy(Bucket=granted, Policy=json.dumps({"Version": "2012-10-17", "Statement": granted_policy}))

    # Positive control: the owner already granted delivery, so no policy write is needed.
    ok = _create(ec2, vpc, granted, tag)
    for fl in ok.get("FlowLogIds") or []:
        ctx.on_cleanup(_teardown(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]), "InvalidFlowLogId.NotFound"))
    assert ok.get("Unsuccessful") == [] and len(ok.get("FlowLogIds") or []) == 1, (
        f"flow log to the pre-granted bucket: FlowLogIds={ok.get('FlowLogIds')!r} "
        f"Unsuccessful={ok.get('Unsuccessful')!r}"
    )
    flow_log = ok["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]+", flow_log), f"CreateFlowLogs returned id {flow_log!r}"

    # The one break: no delivery grant, and the creator may not add one.
    bad = _create(ec2, vpc, bare, tag)
    for fl in bad.get("FlowLogIds") or []:
        ctx.on_cleanup(_teardown(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]), "InvalidFlowLogId.NotFound"))
    assert bad.get("FlowLogIds") == [], f"a flow log was created to the ungranted bucket: {bad.get('FlowLogIds')!r}"
    failures = bad.get("Unsuccessful") or []
    assert [u.get("ResourceId") for u in failures] == [vpc], f"Unsuccessful entries were {failures!r}"
    err = failures[0].get("Error") or {}
    got = (err.get("Code"), err.get("Message"))
    assert got == ("400", f"Access Denied for LogDestination: {bare}. Please check LogDestination permission"), (
        f"per-resource error was {got!r}"
    )

    listed_ok = _until(lambda: _flow_logs_to(ec2, vpc, granted), "the pre-granted flow log listing")
    assert [f["FlowLogId"] for f in listed_ok] == [flow_log], f"flow logs to the granted bucket: {listed_ok!r}"
    assert _flow_logs_to(ec2, vpc, bare) == [], "a flow log to the ungranted bucket is listed"

    left = _statements(s3, bare)
    assert left == bare_policy, f"ungranted bucket policy changed: {left!r}"
    kept = _statements(s3, granted)
    assert kept == granted_policy, f"pre-granted bucket policy was rewritten: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
