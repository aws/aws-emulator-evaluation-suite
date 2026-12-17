"""flow-log-repeating-the-same-partition-options-rejected-as-a-duplicate."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-repeating-the-same-partition-options-rejected-as-a-duplicate"
GROUP = "flow-log-s3-delivery-layout"
SERVICES = ["ec2", "s3"]


@tags("cap:c1", "plane:control", "concern:negative-classes", "axis:rejection")
def run(ctx) -> None:
    """Partition options are part of an S3 flow log's identity: on one VPC, traffic type and bucket
    path, changed hourly and Hive options make a second flow log; repeating the options is refused.
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-fldup-").lower()
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    vpc_id = ec2.create_vpc(CidrBlock="10.75.0.0/16",
                            TagSpecifications=_tag_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    path = f"arn:aws:s3:::{bucket}/layout"
    daily = {"FileFormat": "plain-text", "HiveCompatiblePartitions": False, "PerHourPartition": False}
    hourly_hive = {"FileFormat": "plain-text", "HiveCompatiblePartitions": True,
                   "PerHourPartition": True}
    original = _create(ctx, ec2, vpc_id, path, daily)

    # the legal neighbour: the same path with other partition options is a distinct flow log
    variant = _create(ctx, ec2, vpc_id, path, hourly_hive)
    assert variant != original, f"the options variant reused flow log id {original!r}"

    try:
        out = ec2.create_flow_logs(**_request(ctx, vpc_id, path, daily))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        for fid in out.get("FlowLogIds") or []:
            ctx.on_cleanup(lambda fid=fid: ec2.delete_flow_logs(FlowLogIds=[fid]))
        got = ("accepted", repr(out.get("FlowLogIds")), repr(out.get("Unsuccessful")))
    want = ("FlowLogAlreadyExists",
            "Error. There is an existing Flow Log with the same configuration and log destination.")
    assert got == want, f"repeating the original options answered {got!r}, expected {want!r}"

    expect = sorted([original, variant])
    on_vpc = _flow_logs_on(ec2, vpc_id, until=lambda ids: ids == expect)
    assert on_vpc == expect, f"after the refusal the VPC holds {on_vpc!r}, expected {expect!r}"
    read = {f["FlowLogId"]: f for f in ec2.describe_flow_logs(FlowLogIds=expect)["FlowLogs"]}
    for fid, opts in ((original, daily), (variant, hourly_hive)):
        assert fid in read and read[fid]["DestinationOptions"] == opts, (
            f"flow log {fid!r} reads {read.get(fid)!r}; its options should be {opts!r}"
        )
        assert read[fid]["LogDestination"] == path, (
            f"flow log {fid!r} delivers to {read[fid]['LogDestination']!r}, created for {path!r}"
        )


def _tag_spec(ctx, kind):
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-fldup-")},
        {"Key": "sim2real", "Value": CHECK}]}]


def _request(ctx, vpc_id, destination, options):
    return {"ResourceIds": [vpc_id], "ResourceType": "VPC", "TrafficType": "ALL",
            "LogDestinationType": "s3", "LogDestination": destination,
            "DestinationOptions": options, "TagSpecifications": _tag_spec(ctx, "vpc-flow-log")}


def _create(ctx, ec2, vpc_id, destination, options):
    out = ec2.create_flow_logs(**_request(ctx, vpc_id, destination, options))
    ids = out.get("FlowLogIds") or []
    for fid in ids:
        ctx.on_cleanup(lambda fid=fid: ec2.delete_flow_logs(FlowLogIds=[fid]))
    assert len(ids) == 1 and not out.get("Unsuccessful"), (
        f"CreateFlowLogs to {destination!r} returned {ids!r}, unsuccessful {out.get('Unsuccessful')!r}"
    )
    return ids[0]


def _flow_logs_on(ec2, vpc_id, until, budget_s=120.0):
    """Flow log ids on the VPC, polled until ``until`` holds or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = []
        for page in ec2.get_paginator("describe_flow_logs").paginate(
                Filters=[{"Name": "resource-id", "Values": [vpc_id]}]):
            ids += [f["FlowLogId"] for f in page["FlowLogs"]]
        ids.sort()
        if until(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _gone_ok(fn, not_found):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    _gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
