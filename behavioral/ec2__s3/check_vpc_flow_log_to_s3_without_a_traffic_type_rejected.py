"""vpc-flow-log-to-s3-without-a-traffic-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-flow-log-to-s3-without-a-traffic-type-rejected"
GROUP = "flow-log-s3-layout"
SERVICES = ["ec2", "s3"]


@tags("cap:c1", "plane:control", "concern:negative-classes", "axis:rejection")
def run(ctx) -> None:
    """A VPC flow log to S3 that omits TrafficType is refused: no flow log exists and the bucket
    gains no delivery grant for its prefix, while the same request naming ALL is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-s3-create-flow-log.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-notraffic-").lower()
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _drain_and_delete(s3, bucket), "NoSuchBucket"))

    vpc_id = ec2.create_vpc(CidrBlock="10.75.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-nt-")},
                                        {"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    def request(prefix, **traffic):
        return lambda: ec2.create_flow_logs(
            ResourceIds=[vpc_id], ResourceType="VPC", LogDestinationType="s3",
            LogDestination=f"arn:aws:s3:::{bucket}/{prefix}", **traffic)

    err = _refusal(request("untyped"))
    assert err["Code"] == "InvalidParameter", f"omitting TrafficType answered {err!r}"
    assert err["Message"] == "traffic-type is required when the resource-type is VPC, Subnet or NetworkInterface", (
        f"omitting TrafficType answered message {err['Message']!r}"
    )

    accepted = request("typed", TrafficType="ALL")()
    kept = list(accepted.get("FlowLogIds") or [])
    for fid in kept:
        ctx.on_cleanup(_teardown(lambda f=fid: ec2.delete_flow_logs(FlowLogIds=[f]),
                                 "InvalidFlowLogId.NotFound"))
    assert not accepted.get("Unsuccessful") and len(kept) == 1, (
        f"the same request naming TrafficType ALL did not create one flow log: {accepted!r}"
    )
    assert re.fullmatch(r"fl-[0-9a-f]+", kept[0]), f"CreateFlowLogs returned FlowLogId {kept[0]!r}"

    def own_flow_logs():
        pages = ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-id", "Values": [vpc_id]}])
        return [f for page in pages for f in page["FlowLogs"]]

    listed = _until(own_flow_logs, lambda fl: len(fl) >= 1, "the accepted flow log lists")
    assert [(f["FlowLogId"], f["LogDestination"], f["TrafficType"]) for f in listed] == [
        (kept[0], f"arn:aws:s3:::{bucket}/typed", "ALL")
    ], f"flow logs on the VPC are {listed!r}, expected only the accepted one"

    def put_grants():
        doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        return sorted(st["Resource"] for st in doc.get("Statement", [])
                      if st.get("Action") == "s3:PutObject")

    grants = _until(put_grants, lambda g: len(g) >= 1, "the bucket gains a delivery grant")
    assert grants == [f"arn:aws:s3:::{bucket}/typed/AWSLogs/{ctx.account}/*"], (
        f"PutObject grants on the bucket are {grants!r}; the refused prefix must hold none"
    )

    def stored_keys():
        pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        return sorted(o["Key"] for page in pages for o in page.get("Contents", []))

    keys = _until(stored_keys, lambda k: len(k) >= 1, "the accepted destination folder appears")
    assert keys == [f"typed/AWSLogs/{ctx.account}/"], (
        f"objects in the bucket are {keys!r}; nothing may sit under the refused prefix"
    )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _drain_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _refusal(call):
    """The error a call is refused with; an acceptance raises, naming what came back."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the request was accepted instead of refused: {got!r}")


def _until(read, done, what, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            seen = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
                raise
            seen = []
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
