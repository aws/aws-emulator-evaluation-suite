"""vpc-flow-log-to-s3-applies-documented-defaults."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vpc-flow-log-to-s3-applies-documented-defaults"
GROUP = "flow-log-configuration"
SERVICES = ["ec2", "s3"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each VPC in one batched CreateFlowLogs call to the same S3 destination reads back its own
    full set of documented defaults, correctly bound by ResourceId with no aliasing between them.
    """
    vpc_a = _vpc(ctx, "10.4.0.0/16")
    vpc_b = _vpc(ctx, "10.5.0.0/16")
    bucket = _bucket(ctx)
    dest = f"arn:aws:s3:::{bucket}"

    resp = _create_flow_logs(ctx, ResourceIds=[vpc_a, vpc_b], ResourceType="VPC",
                             TrafficType="ALL", LogDestinationType="s3", LogDestination=dest)
    ids = resp.get("FlowLogIds") or []
    assert resp.get("Unsuccessful") == [] and len(ids) == 2, (
        f"a batched CreateFlowLogs for two VPCs to {dest!r} did not create exactly two flow logs: "
        f"FlowLogIds={ids!r} Unsuccessful={resp.get('Unsuccessful')!r}"
    )

    got = ctx.client("ec2").describe_flow_logs(FlowLogIds=sorted(ids))["FlowLogs"]
    assert sorted(f["FlowLogId"] for f in got) == sorted(ids), (
        f"DescribeFlowLogs(FlowLogIds={sorted(ids)!r}) returned "
        f"{[f['FlowLogId'] for f in got]!r}"
    )
    by_resource = {f["ResourceId"]: f for f in got}
    assert set(by_resource) == {vpc_a, vpc_b}, (
        f"the batch's two flow logs bind to ResourceIds {sorted(by_resource)!r}, expected "
        f"exactly {sorted([vpc_a, vpc_b])!r} with no aliasing between them"
    )
    for vpc, f in by_resource.items():
        declared = {k: f.get(k) for k in ("TrafficType", "LogDestinationType", "LogDestination")}
        assert declared == {"TrafficType": "ALL", "LogDestinationType": "s3",
                            "LogDestination": dest}, (
            f"flow log on {vpc!r} declared fields read back {declared!r}"
        )
        assert f.get("MaxAggregationInterval") == 600, (
            f"flow log on {vpc!r}: MaxAggregationInterval defaults to 600 s, read back "
            f"{f.get('MaxAggregationInterval')!r}"
        )
        assert f.get("LogFormat") == _DEFAULT_LOG_FORMAT, (
            f"flow log on {vpc!r}: LogFormat defaults to the version-2 field list, read back "
            f"{f.get('LogFormat')!r}"
        )
        assert f.get("DestinationOptions") == {"FileFormat": "plain-text",
                                                "HiveCompatiblePartitions": False,
                                                "PerHourPartition": False}, (
            f"flow log on {vpc!r}: DestinationOptions defaults read back "
            f"{f.get('DestinationOptions')!r}"
        )
        status = (f.get("FlowLogStatus"), f.get("DeliverLogsStatus"))
        assert status == ("ACTIVE", "SUCCESS"), (
            f"flow log on {vpc!r}: (FlowLogStatus, DeliverLogsStatus) is {status!r}"
        )
        leaked = sorted(k for k in ("LogGroupName", "DeliverLogsPermissionArn",
                                    "DeliverCrossAccountRole", "DeliverLogsErrorMessage")
                        if k in f)
        assert leaked == [], (
            f"flow log on {vpc!r}: an S3 flow log reports CloudWatch-Logs-only or error keys it "
            f"never had: {({k: f[k] for k in leaked})!r} -- an omission must stay an omission"
        )
        assert f.get("Tags") == [], (
            f"flow log on {vpc!r}: a flow log created untagged reads back Tags={f.get('Tags')!r}"
        )


_POLL_DEADLINE_S = 240.0  # a ceiling for a poll to FAIL at; never asserted as a latency

#: The format AWS applies when CreateFlowLogs is given no LogFormat (the version-2 default fields).
_DEFAULT_LOG_FORMAT = (
    "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} "
    "${protocol} ${packets} ${bytes} ${start} ${end} ${action} ${log-status}"
)


def _poll(probe, predicate, *, timeout_s=_POLL_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result); FAIL (never skip) naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error_code(fn) -> str:
    """The AWS error code fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _vpc(ctx, cidr: str) -> str:
    """A fresh VPC; its delete is registered FIRST so it pops after every flow log on it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-fl-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    return vpc


def _bucket(ctx) -> str:
    """A fresh bucket in ctx.region, emptied (every version) and deleted on cleanup."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fl-dest-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_drop)
    return name


def _create_flow_logs(ctx, **kwargs) -> dict:
    """CreateFlowLogs, with a delete registered for EVERY id it returns.

    Deleting the VPC or subnet does not delete its flow log (measured: still ACTIVE and describable
    a minute after DeleteVpc returned), so each id is deleted explicitly, before the VPC.
    """
    ec2 = ctx.client("ec2")
    resp = ec2.create_flow_logs(**kwargs)
    for fl in resp.get("FlowLogIds") or []:
        ctx.on_cleanup(lambda fl=fl: ec2.delete_flow_logs(FlowLogIds=[fl]))
    return resp


def _s3_flow_log(ctx, vpc: str, destination: str, **extra) -> str:
    """One VPC flow log to an S3 destination ARN; asserts it was created and returns its id."""
    kw = {"ResourceIds": [vpc], "ResourceType": "VPC", "TrafficType": "ALL",
          "LogDestinationType": "s3", "LogDestination": destination}
    kw.update(extra)
    resp = _create_flow_logs(ctx, **kw)
    assert resp.get("Unsuccessful") == [] and len(resp.get("FlowLogIds") or []) == 1, (
        f"CreateFlowLogs to {destination!r} did not create exactly one flow log: "
        f"FlowLogIds={resp.get('FlowLogIds')!r} Unsuccessful={resp.get('Unsuccessful')!r}"
    )
    return resp["FlowLogIds"][0]


def _describe_flow_log(ctx, fl: str) -> dict:
    """The one flow log with id `fl`; fails naming what DescribeFlowLogs returned."""
    got = ctx.client("ec2").describe_flow_logs(FlowLogIds=[fl])["FlowLogs"]
    assert [f["FlowLogId"] for f in got] == [fl], (
        f"DescribeFlowLogs(FlowLogIds=[{fl!r}]) returned {[f['FlowLogId'] for f in got]!r}"
    )
    return got[0]


def _flow_log_ids(ctx, filters: list[dict]) -> list[str]:
    """Sorted ids DescribeFlowLogs returns for `filters`, every page followed."""
    ids: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_flow_logs").paginate(Filters=filters):
        ids.extend(f["FlowLogId"] for f in page.get("FlowLogs") or [])
    return sorted(ids)


def _log_group(ctx, name: str, retention_days: int | None = None) -> str:
    """A log group named `name` (optionally with retention), deleted on cleanup."""
    logs = ctx.client("logs")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=name))
    if retention_days is not None:
        logs.put_retention_policy(logGroupName=name, retentionInDays=retention_days)
    return name


def _log_groups_named(ctx, *, prefix: str | None = None, pattern: str | None = None) -> list[dict]:
    """Every log group DescribeLogGroups returns for a prefix OR a pattern, all pages."""
    kw = {"logGroupNamePrefix": prefix} if prefix is not None else {"logGroupNamePattern": pattern}
    out: list[dict] = []
    for page in ctx.client("logs").get_paginator("describe_log_groups").paginate(**kw):
        out.extend(page.get("logGroups") or [])
    return out


def _delivery_role(ctx) -> str:
    """An IAM role the flow-logs service may assume to write to CloudWatch Logs; returns its ARN."""
    import json

    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fl-deliver-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(
        RoleName=name, PolicyName="deliver-flow-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups",
                       "logs:DescribeLogStreams"],
            "Resource": "*"}]}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver-flow-logs"))
    return arn


def _cwl_flow_log(ctx, vpc: str, group: str, role_arn: str, **extra) -> str:
    """One VPC flow log to a CloudWatch Logs group, retried while a fresh role is not yet usable."""
    kw = {"ResourceIds": [vpc], "ResourceType": "VPC", "TrafficType": "ALL",
          "LogGroupName": group, "DeliverLogsPermissionArn": role_arn}
    kw.update(extra)
    deadline = time.monotonic() + 90.0
    while True:
        resp = _create_flow_logs(ctx, **kw)
        if resp.get("Unsuccessful") == [] and len(resp.get("FlowLogIds") or []) == 1:
            return resp["FlowLogIds"][0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"CreateFlowLogs to log group {group!r} did not create one flow log within 90s: "
                f"FlowLogIds={resp.get('FlowLogIds')!r} Unsuccessful={resp.get('Unsuccessful')!r}"
            )
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
