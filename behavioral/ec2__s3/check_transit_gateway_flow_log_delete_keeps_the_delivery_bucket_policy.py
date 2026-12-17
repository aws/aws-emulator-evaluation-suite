"""transit-gateway-flow-log-delete-keeps-the-delivery-bucket-policy."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-flow-log-delete-keeps-the-delivery-bucket-policy"
GROUP = "flow-log-destination"
SERVICES = ["ec2", "s3"]

_SCENARIO = "tgw-fl-s3-policy"


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A transit gateway flow log to S3 adds the log-delivery grants to a bucket with no policy,
    and deleting the flow log leaves that bucket policy exactly as it was.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/delete-flow-log.html
    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/flow-logs-s3.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")

    bucket = _bucket(ctx, s3)
    start = _statements(s3, bucket)
    assert start == [], f"a new bucket must start with no policy; it holds {start!r}"
    tgw_id, tgw_arn = _transit_gateway(ctx, ec2)
    partition = tgw_arn.split(":")[1]

    resp = ec2.create_flow_logs(
        ResourceType="TransitGateway",
        ResourceIds=[tgw_id],
        LogDestinationType="s3",
        LogDestination=f"arn:{partition}:s3:::{bucket}",
        MaxAggregationInterval=60,
        TagSpecifications=[_tags("vpc-flow-log", bucket)],
    )
    for fl in resp.get("FlowLogIds", []):
        ctx.on_cleanup(_teardown(lambda fl=fl: ec2.delete_flow_logs(FlowLogIds=[fl]),
                                 "InvalidFlowLogId.NotFound"))
    assert resp.get("Unsuccessful") == [], f"CreateFlowLogs reported {resp.get('Unsuccessful')!r}"
    assert len(resp["FlowLogIds"]) == 1, f"expected one flow log id, got {resp['FlowLogIds']!r}"
    fl_id = resp["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", fl_id), f"flow log id {fl_id!r} is not fl-<hex>"

    listed = _poll(lambda: _flow_logs_on(ec2, tgw_id), lambda v: len(v) == 1,
                   description="the flow log to list on the transit gateway")
    assert [(f["FlowLogId"], f["LogDestinationType"], f["LogDestination"]) for f in listed] == [
        (fl_id, "s3", f"arn:{partition}:s3:::{bucket}")
    ], f"DescribeFlowLogs on the transit gateway returned {listed!r}"

    before = _poll(lambda: _statements(s3, bucket), lambda v: len(v) == 2,
                   description="the log-delivery grants on the bucket")
    by_action = {json.dumps(st.get("Action")): st for st in before}
    src = {"StringEquals": {"aws:SourceAccount": ctx.account},
           "ArnLike": {"aws:SourceArn": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*"}}
    write = by_action.get('"s3:PutObject"', {})
    check = by_action.get('"s3:GetBucketAcl"', {})
    assert sorted(by_action) == ['"s3:GetBucketAcl"', '"s3:PutObject"'], (
        f"the added policy's statements grant {sorted(by_action)!r}"
    )
    assert write.get("Sid", "").startswith("AWSLogDeliveryWrite"), f"write grant Sid was {write.get('Sid')!r}"
    assert check.get("Sid", "").startswith("AWSLogDeliveryAclCheck"), f"ACL grant Sid was {check.get('Sid')!r}"
    assert write.get("Principal") == {"Service": "delivery.logs.amazonaws.com"}, (
        f"AWSLogDeliveryWrite principal was {write.get('Principal')!r}"
    )
    assert (write.get("Effect"), write.get("Action")) == ("Allow", "s3:PutObject"), (
        f"AWSLogDeliveryWrite grants {write.get('Effect')!r} {write.get('Action')!r}"
    )
    assert write.get("Resource") == f"arn:{partition}:s3:::{bucket}/AWSLogs/{ctx.account}/*", (
        f"AWSLogDeliveryWrite resource was {write.get('Resource')!r}"
    )
    want_write_cond = {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                        "aws:SourceAccount": ctx.account},
                       "ArnLike": src["ArnLike"]}
    assert write.get("Condition") == want_write_cond, (
        f"AWSLogDeliveryWrite condition was {write.get('Condition')!r}"
    )
    assert (check.get("Effect"), check.get("Action"), check.get("Resource"), check.get("Condition")) == (
        "Allow", "s3:GetBucketAcl", f"arn:{partition}:s3:::{bucket}", src
    ), f"AWSLogDeliveryAclCheck was {check!r}"

    gone = ec2.delete_flow_logs(FlowLogIds=[fl_id])
    assert gone.get("Unsuccessful") == [], f"DeleteFlowLogs reported {gone.get('Unsuccessful')!r}"
    _poll(lambda: _flow_logs_on(ec2, tgw_id), lambda v: v == [],
          description="the deleted flow log to leave the transit gateway's listing")

    reads = [_statements(s3, bucket) for _ in range(3)]
    for after in reads:
        assert _canon(after) == _canon(before), (
            f"after DeleteFlowLogs the bucket policy changed: before {before!r}, after {after!r}"
        )


def _canon(statements: list) -> list:
    return sorted(json.dumps(st, sort_keys=True) for st in statements)


def _statements(s3, bucket: str) -> list:
    try:
        doc = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return []
        raise
    return json.loads(doc).get("Statement", [])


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
    name = ctx.unique_name("sim2real-xsvc-tgwfl-").lower()[:63]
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
