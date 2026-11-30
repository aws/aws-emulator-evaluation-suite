"""flow-log-for-an-unknown-subnet-or-network-interface-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "flow-log-for-an-unknown-subnet-or-network-interface-rejected"
GROUP = "flow-log-validation"
SERVICES = ["ec2", "s3"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A flow log for a subnet or network interface id that does not exist is refused the
    resource-specific NotFound code, not the VPC one; a real id of each type to the same bucket
    is its positive control.
    """
    vpc = _vpc(ctx, "10.2.0.0/16")
    subnet = _subnet(ctx, vpc, "10.2.0.0/24")
    sg = _security_group(ctx, vpc)
    eni = _eni(ctx, subnet, sg)
    bucket = _bucket(ctx)
    dest = f"arn:aws:s3:::{bucket}"
    ghost_subnet = "subnet-0" + "f" * 16
    ghost_eni = "eni-0" + "f" * 16

    err = _error(lambda: _create_flow_logs(
        ctx, ResourceIds=[ghost_subnet], ResourceType="Subnet", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=dest))
    assert err["Code"] == "InvalidSubnetId.NotFound", f"an unknown subnet id was refused {err!r}"
    assert err["Message"] == f"Unknown resource {ghost_subnet}", (
        f"an unknown subnet id's refusal carries the message {err['Message']!r}"
    )
    listed = _flow_log_ids(ctx, [{"Name": "resource-id", "Values": [ghost_subnet]}])
    assert listed == [], f"flow logs for the unknown subnet are listed: {listed!r}"

    control_subnet = _s3_flow_log(ctx, subnet, dest, ResourceType="Subnet")
    got_subnet = _describe_flow_log(ctx, control_subnet).get("ResourceId")
    assert got_subnet == subnet, f"the subnet control reads ResourceId {got_subnet!r}, expected {subnet!r}"

    err2 = _error(lambda: _create_flow_logs(
        ctx, ResourceIds=[ghost_eni], ResourceType="NetworkInterface", TrafficType="ALL",
        LogDestinationType="s3", LogDestination=dest))
    assert err2["Code"] == "InvalidNetworkInterfaceId.NotFound", (
        f"an unknown network interface id was refused {err2!r}"
    )
    assert err2["Message"] == f"Unknown resource {ghost_eni}", (
        f"an unknown network interface id's refusal carries the message {err2['Message']!r}"
    )
    listed2 = _flow_log_ids(ctx, [{"Name": "resource-id", "Values": [ghost_eni]}])
    assert listed2 == [], f"flow logs for the unknown network interface are listed: {listed2!r}"

    control_eni = _s3_flow_log(ctx, eni, dest, ResourceType="NetworkInterface")
    got_eni = _describe_flow_log(ctx, control_eni).get("ResourceId")
    assert got_eni == eni, f"the ENI control reads ResourceId {got_eni!r}, expected {eni!r}"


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


def _error(fn) -> dict:
    """The {"Code", "Message"} error fn() raises; RAISES when the call succeeds, never a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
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


def _subnet(ctx, vpc: str, cidr: str) -> str:
    """A fresh subnet in `vpc`, deleted on cleanup before the VPC."""
    ec2 = ctx.client("ec2")
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "subnet",
                            "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-fl-sn-")}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: ec2.delete_subnet(SubnetId=subnet))
    return subnet


def _security_group(ctx, vpc: str) -> str:
    """A fresh security group in `vpc`, deleted on cleanup before the VPC."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-fl-sg-")
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real flow-log check", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg))
    return sg


def _eni(ctx, subnet: str, sg: str) -> str:
    """A fresh network interface in `subnet`, deleted on cleanup before the subnet."""
    ec2 = ctx.client("ec2")
    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[sg], Description="sim2real flow-log check",
        TagSpecifications=[{"ResourceType": "network-interface",
                            "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-fl-eni-")}]}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni))
    return eni


def _bucket(ctx) -> str:
    """A fresh bucket in ctx.region, emptied (every version) and deleted on cleanup."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-fl-dest-")
    if ctx.region == "us-east-1":  # CreateBucket rejects an explicit LocationConstraint for this region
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
