"""transit-gateway-flow-log-to-a-missing-bucket-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-flow-log-to-a-missing-bucket-rejected"
GROUP = "flow-log-destination"
SERVICES = ["ec2", "s3"]

_SCENARIO = "tgw-fl-s3-missing"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A transit gateway flow log naming a bucket that does not exist is refused per resource in a
    200 and leaves no flow log; the same request naming the check's own bucket is accepted.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/flow-logs-s3.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    tgw_id, tgw_arn = _transit_gateway(ctx, ec2)
    partition = tgw_arn.split(":")[1]
    missing = ctx.unique_name("sim2real-xsvc-absent-").lower()[:63]
    head = _head_code(s3, missing)
    assert head == "404", f"the bucket the request names must not exist; HeadBucket answered {head!r}"

    refused = _create(ctx, ec2, tgw_id, f"arn:{partition}:s3:::{missing}")
    assert refused.get("FlowLogIds") == [], f"a flow log was created anyway: {refused.get('FlowLogIds')!r}"
    rows = [(u.get("ResourceId"), u.get("Error", {}).get("Code"), u.get("Error", {}).get("Message"))
            for u in refused.get("Unsuccessful", [])]
    assert rows == [(tgw_id, "400", f"LogDestination: {missing} does not exist")], (
        f"expected one per-resource refusal naming the missing bucket, got {rows!r}"
    )
    after = _flow_logs_on(ec2, tgw_id)
    assert after == [], f"the refused request left flow logs on the transit gateway: {after!r}"

    bucket = _bucket(ctx, s3)
    accepted = _create(ctx, ec2, tgw_id, f"arn:{partition}:s3:::{bucket}")
    assert accepted.get("Unsuccessful") == [], (
        f"the same request naming an existing bucket was refused: {accepted.get('Unsuccessful')!r}"
    )
    assert len(accepted.get("FlowLogIds", [])) == 1, f"expected one flow log id, got {accepted!r}"
    fl_id = accepted["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", fl_id), f"flow log id {fl_id!r} is not fl-<hex>"
    listed = _poll(lambda: _flow_logs_on(ec2, tgw_id), lambda v: len(v) == 1,
                   description="the accepted flow log to list on the transit gateway")
    assert [(f["FlowLogId"], f["LogDestination"]) for f in listed] == [
        (fl_id, f"arn:{partition}:s3:::{bucket}")
    ], f"the transit gateway lists {listed!r}, expected only the flow log to the existing bucket"


def _create(ctx, ec2, tgw_id: str, destination: str) -> dict:
    resp = ec2.create_flow_logs(
        ResourceType="TransitGateway",
        ResourceIds=[tgw_id],
        LogDestinationType="s3",
        LogDestination=destination,
        MaxAggregationInterval=60,
        TagSpecifications=[_tags("vpc-flow-log", tgw_id)],
    )
    for fl in resp.get("FlowLogIds", []):
        ctx.on_cleanup(_teardown(lambda fl=fl: ec2.delete_flow_logs(FlowLogIds=[fl]),
                                 "InvalidFlowLogId.NotFound"))
    return resp


def _head_code(s3, bucket: str) -> str:
    try:
        got = s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"HeadBucket found the bucket: {got.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _flow_logs_on(ec2, resource_id: str) -> list:
    out = []
    for page in ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [resource_id]}]
    ):
        out.extend(page["FlowLogs"])
    return out


def _poll(probe, done, *, timeout_s: float = 120.0, description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {timeout_s}s waiting for {description}; last {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(resource_type: str, name: str) -> dict:
    return {"ResourceType": resource_type,
            "Tags": [{"Key": "sim2real", "Value": _SCENARIO}, {"Key": "Name", "Value": name}]}


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-tgwdst-").lower()[:63]
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _empty_and_delete() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    s3.delete_objects(Bucket=name, Delete={"Objects": keys})
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": _SCENARIO}]})
    return name


def _transit_gateway(ctx, ec2) -> tuple[str, str]:
    """A transit gateway of the check's own, available, deleted and waited out at the end."""
    name = ctx.unique_name("sim2real-xsvc-tgw-")
    tgw = ec2.create_transit_gateway(
        Description=name, TagSpecifications=[_tags("transit-gateway", name)]
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]

    def _delete() -> None:
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise
        _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("deleted", None), timeout_s=600.0,
              description="the transit gateway to be deleted")

    ctx.on_cleanup(_delete)
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r} is not tgw-<hex>"
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 200.0))
    _poll(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available", timeout_s=cap,
          description="the transit gateway to become available")
    return tgw_id, tgw["TransitGatewayArn"]


def _tgw_state(ec2, tgw_id: str):
    try:
        found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return None
        raise
    return found[0]["State"] if found else None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
