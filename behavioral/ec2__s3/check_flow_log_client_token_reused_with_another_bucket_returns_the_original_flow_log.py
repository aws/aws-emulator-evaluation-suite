"""flow-log-client-token-reused-with-another-bucket-returns-the-original-flow-log."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-client-token-reused-with-another-bucket-returns-the-original-flow-log"
GROUP = "idempotency"
SERVICES = ["ec2", "s3"]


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


def _new_bucket(ctx, s3, stem: str) -> str:
    name = ctx.unique_name(stem).lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    return name


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _vpc_flow_logs(ec2, vpc: str) -> list:
    return ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [vpc]}])["FlowLogs"]


def _clear_flow_logs(ec2, vpc: str) -> None:
    ids = [f["FlowLogId"] for f in _vpc_flow_logs(ec2, vpc)]
    if ids:
        left = ec2.delete_flow_logs(FlowLogIds=ids).get("Unsuccessful", [])
        assert not left, f"DeleteFlowLogs did not delete {left!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFlowLogs ClientToken reused with a different S3 destination returns the original flow
    log: no flow log targets the second bucket and S3 holds no delivery policy on it.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    primary = _new_bucket(ctx, s3, "sim2real-xsvc-fltok-a-")
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, primary), "NoSuchBucket"))
    other = _new_bucket(ctx, s3, "sim2real-xsvc-fltok-b-")
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, other), "NoSuchBucket"))

    vpc = ec2.create_vpc(
        CidrBlock="10.84.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-fltok-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ctx.on_cleanup(lambda: _clear_flow_logs(ec2, vpc))

    token = f"fl-{uuid.uuid4()}"
    base = dict(
        ResourceIds=[vpc], ResourceType="VPC", TrafficType="REJECT", LogDestinationType="s3",
        ClientToken=token,
        TagSpecifications=[{"ResourceType": "vpc-flow-log",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )
    made = ec2.create_flow_logs(**base, LogDestination=f"arn:aws:s3:::{primary}")
    assert made.get("Unsuccessful", []) == [], f"control create refused: {made['Unsuccessful']!r}"
    assert len(made["FlowLogIds"]) == 1, f"control create returned {made['FlowLogIds']!r}"
    flow_id = made["FlowLogIds"][0]

    reused = ec2.create_flow_logs(**base, LogDestination=f"arn:aws:s3:::{other}")
    assert reused.get("Unsuccessful", []) == [], f"reuse reported failures {reused['Unsuccessful']!r}"
    assert reused["ClientToken"] == token, "the reused request did not echo its ClientToken"
    assert reused["FlowLogIds"] == [flow_id], (
        f"the reused token returned {reused['FlowLogIds']!r}, expected the original flow log only"
    )

    deadline = time.monotonic() + 30
    while True:
        listed = _vpc_flow_logs(ec2, vpc)
        if listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the original flow log never listed on the VPC within 30s")
        time.sleep(2)
    pairs = [(f["FlowLogId"], f["LogDestination"]) for f in listed]
    assert pairs == [(flow_id, f"arn:aws:s3:::{primary}")], (
        f"VPC flow logs {pairs!r}, expected only the original one on the first bucket"
    )

    # The delivery grant lands on the bucket the flow log really targets, and only there.
    granted = json.loads(s3.get_bucket_policy(Bucket=primary)["Policy"])
    principals = {str(st.get("Principal")) for st in granted["Statement"]}
    assert any("delivery.logs.amazonaws.com" in p for p in principals), (
        f"the destination bucket's policy names principals {sorted(principals)!r}"
    )
    try:
        stray = s3.get_bucket_policy(Bucket=other)["Policy"]
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert err == ("NoSuchBucketPolicy", "The bucket policy does not exist"), (
            f"reading the second bucket's policy gave {err!r}"
        )
    else:
        raise AssertionError(f"the second bucket gained a policy: {stray!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
