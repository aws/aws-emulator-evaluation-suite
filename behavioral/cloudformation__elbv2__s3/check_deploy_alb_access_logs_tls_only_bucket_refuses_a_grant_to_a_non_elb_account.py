"""deploy-alb-access-logs-tls-only-bucket-refuses-a-grant-to-a-non-elb-account."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-alb-access-logs-tls-only-bucket-refuses-a-grant-to-a-non-elb-account"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2", "s3"]

_LOG_PREFIX = "frontdoor"
_TERMINAL = frozenset({"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                       "DELETE_COMPLETE", "DELETE_FAILED"})
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*?) \(Service: (?P<service>\w+), '
    r'Status Code: (?P<status>\d+), Request ID: [^)]+\)(?: \(SDK Attempt Count: \d+\))?" '
    r'\(RequestToken: [^,]+, HandlerErrorCode: (?P<handler>\w+)\)$', re.DOTALL)


def _elb_log_writer(resource) -> dict:
    """The access-log grant: the Elastic Load Balancing log-delivery service may put objects."""
    return {
        "Sid": "ElbLogWriter",
        "Effect": "Allow",
        "Principal": {"Service": "logdelivery.elasticloadbalancing.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": resource,
    }


def _owner_writer(resource) -> dict:
    """The same grant made to the bucket owner's own account instead of the ELB service."""
    return {
        "Sid": "OwnerWriter",
        "Effect": "Allow",
        "Principal": {"AWS": {"Fn::Sub": "arn:aws:iam::${AWS::AccountId}:root"}},
        "Action": "s3:PutObject",
        "Resource": resource,
    }


def _tls_only() -> dict:
    """The statement CDK's enforceSSL writes: deny every S3 action over plain HTTP."""
    return {
        "Effect": "Deny",
        "Principal": {"AWS": "*"},
        "Action": "s3:*",
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        "Resource": [{"Fn::GetAtt": ["Logs", "Arn"]}, {"Fn::Sub": "${Logs.Arn}/*"}],
    }


def _stack_body(writer) -> str:
    """Log bucket, its TLS-only policy plus ``writer``'s grant, and an ALB logging into it."""
    log_objects = {"Fn::Sub": "${Logs.Arn}/" + _LOG_PREFIX + "/AWSLogs/${AWS::AccountId}/*"}
    owner_tag = [{"Key": "sim2real", "Value": {"Ref": "Name"}}]
    return json.dumps({
        "Parameters": {
            "Name": {"Type": "String"},
            "Vpc": {"Type": "AWS::EC2::VPC::Id"},
            "Subnets": {"Type": "List<AWS::EC2::Subnet::Id>"},
        },
        "Resources": {
            "Logs": {
                "Type": "AWS::S3::Bucket",
                "DeletionPolicy": "Delete",
                "Properties": {"BucketName": {"Fn::Sub": "${Name}-logs"}, "Tags": owner_tag},
            },
            "LogsPolicy": {
                "Type": "AWS::S3::BucketPolicy",
                "Properties": {
                    "Bucket": {"Ref": "Logs"},
                    "PolicyDocument": {"Version": "2012-10-17",
                                       "Statement": [_tls_only(), writer(log_objects)]},
                },
            },
            "Firewall": {
                "Type": "AWS::EC2::SecurityGroup",
                "Properties": {"GroupDescription": "load balancer with access logs",
                               "VpcId": {"Ref": "Vpc"}, "Tags": owner_tag},
            },
            "Balancer": {
                "Type": "AWS::ElasticLoadBalancingV2::LoadBalancer",
                "DependsOn": "LogsPolicy",
                "Properties": {
                    "Name": {"Ref": "Name"},
                    "Type": "application",
                    "Scheme": "internet-facing",
                    "Subnets": {"Ref": "Subnets"},
                    "SecurityGroups": [{"Fn::GetAtt": ["Firewall", "GroupId"]}],
                    "LoadBalancerAttributes": [
                        {"Key": "access_logs.s3.enabled", "Value": "true"},
                        {"Key": "access_logs.s3.bucket", "Value": {"Ref": "Logs"}},
                        {"Key": "access_logs.s3.prefix", "Value": _LOG_PREFIX},
                    ],
                    "Tags": owner_tag,
                },
            },
        },
        "Outputs": {"BalancerArn": {"Value": {"Ref": "Balancer"}}},
    })


def _wait_terminal(ctx, cfn, stack_id: str, wanted=_TERMINAL, limit_s: float = 600.0) -> str:
    """Poll DescribeStacks until the status is one of ``wanted``; raise naming the last one."""
    left = ctx.time_left()
    limit_s = limit_s if left is None else max(1.0, min(limit_s, left - 5.0))
    deadline = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack is still {status!r} after {limit_s:.0f}s")
        time.sleep(2)


def _empty_bucket(s3, bucket: str) -> None:
    """Delete what ELB delivered so CloudFormation can remove the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tear_down(ctx, cfn, s3, stack_id: str, bucket: str) -> None:
    """Empty the bucket, delete the stack, and raise unless it ends DELETE_COMPLETE."""
    _empty_bucket(s3, bucket)
    cfn.delete_stack(StackName=stack_id)
    final = _wait_terminal(ctx, cfn, stack_id, frozenset({"DELETE_COMPLETE", "DELETE_FAILED"}))
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {final!r}")


def _start(ctx, cfn, s3, net, subnets, writer, label: str) -> tuple:
    name = ctx.unique_name(f"sim2real-{label}-")
    stack_name = ctx.unique_name(f"sim2real-cf-{label}-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_stack_body(writer),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
        Parameters=[{"ParameterKey": "Name", "ParameterValue": name},
                    {"ParameterKey": "Vpc", "ParameterValue": net.vpc_id},
                    {"ParameterKey": "Subnets", "ParameterValue": ",".join(subnets)}],
    )["StackId"]
    ctx.on_cleanup(lambda: _tear_down(ctx, cfn, s3, stack_id, f"{name}-logs"))
    return stack_id, name


def _failures(cfn, stack_id: str) -> list:
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for e in page["StackEvents"] if e["ResourceStatus"] == "CREATE_FAILED"]


def _lookup_error(elb, name: str) -> tuple:
    """(code, message) DescribeLoadBalancers raises for ``name``; a found balancer raises."""
    try:
        found = elb.describe_load_balancers(Names=[name])["LoadBalancers"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a load balancer named after the rolled-back stack exists: {found!r}")


@tags("axis:rejection", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ALB stack whose TLS-only log bucket lets the ELB log-delivery service put objects deploys
    and ELB writes ELBAccessLogTestFile under the prefix; the twin granting the bucket owner's
    account rolls back with Access Denied for the bucket and leaves no load balancer.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html
    """
    cfn, elb, s3 = ctx.client("cloudformation"), ctx.client("elbv2"), ctx.client("s3")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"an ALB needs two AZs; the network has {len(net.subnet_ids)} subnet(s)"

    # Both stacks start together; they differ only in the principal the bucket policy grants.
    granted_id, granted = _start(ctx, cfn, s3, net, subnets, _elb_log_writer, "albelb")
    refused_id, refused = _start(ctx, cfn, s3, net, subnets, _owner_writer, "albown")

    status = _wait_terminal(ctx, cfn, granted_id)
    assert status == "CREATE_COMPLETE", (
        f"the stack granting the ELB service ended {status!r}: {_failures(cfn, granted_id)!r}")
    bucket = f"{granted}-logs"
    stmts = {s.get("Sid"): s for s in
             json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]}
    want_grant = _elb_log_writer(f"arn:aws:s3:::{bucket}/{_LOG_PREFIX}/AWSLogs/{ctx.account}/*")
    assert stmts.get("ElbLogWriter") == want_grant, (
        f"GetBucketPolicy returned the ELB grant as {stmts.get('ElbLogWriter')!r}")
    balancer_arn = {o["OutputKey"]: o["OutputValue"] for o in
                    cfn.describe_stacks(StackName=granted_id)["Stacks"][0]["Outputs"]}["BalancerArn"]
    attrs = {a["Key"]: a["Value"] for a in elb.describe_load_balancer_attributes(
        LoadBalancerArn=balancer_arn)["Attributes"] if a["Key"].startswith("access_logs.s3.")}
    assert attrs == {"access_logs.s3.enabled": "true", "access_logs.s3.bucket": bucket,
                     "access_logs.s3.prefix": _LOG_PREFIX}, f"access-log attributes read {attrs!r}"

    test_key = f"{_LOG_PREFIX}/AWSLogs/{ctx.account}/ELBAccessLogTestFile"
    left = ctx.time_left()
    limit_s = 180.0 if left is None else max(1.0, min(180.0, left - 5.0))
    deadline = time.monotonic() + limit_s
    while True:
        keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket) for o in page.get("Contents", []))
        if keys or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert keys == [test_key], f"the log bucket holds {keys!r}, expected only {test_key!r}"
    size = s3.head_object(Bucket=bucket, Key=test_key)["ContentLength"]
    assert size > 0, f"ELBAccessLogTestFile is {size!r} bytes"

    status = _wait_terminal(ctx, cfn, refused_id)
    assert status == "ROLLBACK_COMPLETE", (
        f"the stack granting the owner's account ended {status!r}: {_failures(cfn, refused_id)!r}")
    reasons = [why for logical, why in _failures(cfn, refused_id) if logical == "Balancer"]
    assert len(reasons) == 1, f"the load balancer's CREATE_FAILED reasons are {reasons!r}"
    parts = _HANDLER_REASON.match(reasons[0] or "")
    assert parts is not None, f"the load balancer's failure is not a handler message: {reasons[0]!r}"
    got = (parts["message"], parts["service"], parts["status"], parts["handler"])
    want = (f"Access Denied for bucket: {refused}-logs. Please check S3bucket permission",
            "ElasticLoadBalancingV2", "400", "InvalidRequest")
    assert got == want, f"the load balancer failed with {got!r}, expected {want!r}"
    missing = _lookup_error(elb, refused)
    assert missing == ("LoadBalancerNotFound", f"Load balancers '[{refused}]' not found"), (
        f"looking up the refused load balancer raised {missing!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
