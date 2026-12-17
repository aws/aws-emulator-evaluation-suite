"""transit-gateway-flow-log-with-a-600-second-aggregation-interval-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-flow-log-with-a-600-second-aggregation-interval-rejected"
GROUP = "transit-gateway-flow-logs"
SERVICES = ["ec2", "s3"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _guarded(undo, *gone: str):
    """Cleanup that runs ``undo()`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _wait_for(read, ok, label: str, budget_s: float):
    """Read until ``ok(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(2.0)


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "deleted"


def _drop_tgw(ec2, tgw_id: str) -> None:
    """Delete the transit gateway and wait until it reads deleted."""
    if _tgw_state(ec2, tgw_id) != "deleted":
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
              "transit gateway deleted", 600.0)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


def _tgw_flow_logs(ec2, tgw_id: str) -> list[dict]:
    found = []
    for page in ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-id", "Values": [tgw_id]}]):
        found += page["FlowLogs"]
    return found


def _statements(s3, bucket: str) -> list[dict]:
    try:
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        return []


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A transit gateway flow log to S3 must aggregate over 60 seconds: 600 is refused, creating no
    flow log and no bucket grant, while the same request with 60 creates both.

    Reference: https://docs.aws.amazon.com/vpc/latest/tgw/flowlog-s3-create.html
    """
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-xsvc-tgwfl-").lower()[:60]

    cfg = {"Bucket": name}
    # us-east-1 is S3's default location and refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**cfg)
    ctx.on_cleanup(_guarded(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAGS})

    tgw = ec2.create_transit_gateway(
        Description=f"sim2real {name}",
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": _TAGS + [{"Key": "Name", "Value": name}]}],
    )["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    ctx.on_cleanup(_guarded(lambda: _drop_tgw(ec2, tgw_id), "InvalidTransitGatewayID.NotFound"))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"CreateTransitGateway returned {tgw_id!r}"
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
              "transit gateway available", _budget(ctx, 900.0))

    destination = f"arn:{partition}:s3:::{name}/tgw/"

    def create(interval: int):
        return ec2.create_flow_logs(
            ResourceType="TransitGateway", ResourceIds=[tgw_id], LogDestinationType="s3",
            LogDestination=destination, MaxAggregationInterval=interval,
            TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _TAGS}],
        )

    def create_tracked(interval: int):
        resp = create(interval)
        for fl in resp.get("FlowLogIds") or []:
            ctx.on_cleanup(_guarded(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]),
                                    "InvalidFlowLogId.NotFound"))
        return resp

    code, msg = _refusal(lambda: create_tracked(600))
    assert code == "InvalidParameter", f"a 600 s interval on a transit gateway gave code {code!r}"
    assert msg == ("max-aggregation-interval other than 60 sec / 1 min is not supported when the "
                   "resource-type is TransitGateway or TransitGatewayAttachment"), f"and message {msg!r}"
    assert _tgw_flow_logs(ec2, tgw_id) == [], "the refused request left a flow log on the gateway"
    no_policy = _refusal(lambda: s3.get_bucket_policy(Bucket=name))
    assert no_policy[0] == "NoSuchBucketPolicy", (
        f"after the refusal the bucket policy read gave {no_policy!r}, expected none written"
    )

    ok = create_tracked(60)
    assert ok.get("Unsuccessful") == [] and len(ok.get("FlowLogIds") or []) == 1, (
        f"the 60 s flow log was not created: {ok!r}"
    )
    fl_id = ok["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", fl_id), f"CreateFlowLogs returned id {fl_id!r}"
    listed = _wait_for(lambda: _tgw_flow_logs(ec2, tgw_id), lambda fls: len(fls) >= 1,
                       "the created flow log listed", _budget(ctx, 120.0))
    assert [f["FlowLogId"] for f in listed] == [fl_id], (
        f"the gateway lists flow logs {[f['FlowLogId'] for f in listed]!r}, expected only the 60 s one"
    )
    got = listed[0]
    assert (got["ResourceId"], got["LogDestinationType"], got["LogDestination"],
            got["MaxAggregationInterval"]) == (tgw_id, "s3", destination, 60), (
        f"the flow log reads {got!r}"
    )

    # The accepted request is what makes the flow logs service grant delivery into the bucket.
    stmts = _wait_for(lambda: _statements(s3, name), bool, "delivery grants written",
                      _budget(ctx, 120.0))
    write = [st for st in stmts if st.get("Action") == "s3:PutObject"]
    assert len(write) == 1, f"the bucket policy holds {len(write)} PutObject grant(s): {stmts!r}"
    assert write[0].get("Principal") == {"Service": "delivery.logs.amazonaws.com"}, (
        f"the PutObject grant names principal {write[0].get('Principal')!r}"
    )
    assert write[0].get("Resource") == f"arn:{partition}:s3:::{name}/tgw/AWSLogs/{ctx.account}/*", (
        f"the PutObject grant covers {write[0].get('Resource')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
