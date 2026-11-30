"""vpc-flow-log-to-s3-appends-delivery-grants-to-an-existing-bucket-policy."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "vpc-flow-log-to-s3-appends-delivery-grants-to-an-existing-bucket-policy"
GROUP = "flow-log-delivery-permissions"
SERVICES = ["ec2", "s3"]


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateFlowLogs to S3 appends the log-delivery PutObject and GetBucketAcl grants to the bucket
    policy, keeping its pre-existing enforce-SSL deny verbatim; an overwrite would drop the guard.
    """
    s3 = ctx.client("s3")
    vpc = _vpc(ctx, "10.2.0.0/16")
    bucket = _bucket(ctx)
    deny = {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    s3.put_bucket_policy(Bucket=bucket,
                         Policy=json.dumps({"Version": "2012-10-17", "Statement": [deny]}))

    _s3_flow_log(ctx, vpc, f"arn:aws:s3:::{bucket}")

    def statements():
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"]).get("Statement", [])

    stmts = _poll(statements, lambda st: len(st) >= 3,
                  description=f"bucket {bucket} policy gains the delivery statements")
    sids = sorted(st.get("Sid", "") for st in stmts)
    assert len(stmts) == 3, f"expected the deny plus two delivery statements, got sids {sids!r}"
    kept = [st for st in stmts if st.get("Sid") == "DenyInsecureTransport"]
    assert kept == [deny], f"the pre-existing deny did not survive the merge verbatim: {kept!r}"

    added = [st for st in stmts if st.get("Sid") != "DenyInsecureTransport"]
    principals = sorted(json.dumps(st.get("Principal"), sort_keys=True) for st in added)
    assert principals == [json.dumps({"Service": "delivery.logs.amazonaws.com"})] * 2, (
        f"the appended statements grant {principals!r}, expected the log-delivery service twice"
    )
    by_action = {st.get("Action"): st for st in added}
    assert sorted(by_action) == ["s3:GetBucketAcl", "s3:PutObject"], (
        f"appended actions are {sorted(by_action)!r}"
    )
    put = by_action["s3:PutObject"]
    assert put.get("Effect") == "Allow" and put.get("Resource") == (
        f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*"
    ), f"PutObject grant is {put!r}, expected Allow on AWSLogs/<this account>/*"
    put_eq = put.get("Condition", {}).get("StringEquals", {})
    assert put_eq == {"s3:x-amz-acl": "bucket-owner-full-control",
                      "aws:SourceAccount": ctx.account}, f"PutObject StringEquals is {put_eq!r}"
    acl = by_action["s3:GetBucketAcl"]
    assert acl.get("Effect") == "Allow" and acl.get("Resource") == f"arn:aws:s3:::{bucket}", (
        f"GetBucketAcl grant is {acl!r}, expected Allow on the bucket itself"
    )
    for st in added:
        like = st.get("Condition", {}).get("ArnLike", {}).get("aws:SourceArn")
        assert like == f"arn:aws:logs:{ctx.region}:{ctx.account}:*", (
            f"statement {st.get('Sid')!r} scopes aws:SourceArn to {like!r}"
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
