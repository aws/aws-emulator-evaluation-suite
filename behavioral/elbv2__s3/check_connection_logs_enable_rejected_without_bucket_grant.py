"""connection-logs-enable-rejected-without-bucket-grant."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-logs-enable-rejected-without-bucket-grant"
GROUP = "cross-service"
SERVICES = ["elbv2", "s3"]

_PREFIX = "conn"
_TEST_FILE = "ELBConnectionLogTestFile"
# ENIs of a deleted load balancer hold its security group for a while after the delete returns.
_SG_RELEASE_S = 600.0


def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted but should have been refused: {result!r}")


def _is_bucket_denial(code, message, bucket):
    """True for the refusal of a bucket Elastic Load Balancing may not write: code plus stable text."""
    text = message or ""
    return (code == "InvalidConfigurationRequest" and "Access Denied for bucket" in text
            and bucket in text)


def _cleanup_ignoring(call, *gone_codes):
    """A teardown running ``call()``; only the resource's own not-found codes count as done."""

    def _run():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_sg_when_released(ec2, sg_id):
    """Delete the group, waiting out DependencyViolation while the balancer's ENIs detach."""
    deadline = time.monotonic() + _SG_RELEASE_S
    delay = 2.0
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _delete_load_balancer(elbv2, arn):
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    _balancer_settles(elbv2, arn, active=False)


def _attrs(elbv2, arn):
    rows = elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
    got = {a["Key"]: a["Value"] for a in rows}
    return {k: got.get(k) for k in
            ("connection_logs.s3.enabled", "connection_logs.s3.bucket", "connection_logs.s3.prefix")}


def _keys(s3, bucket):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
    return sorted(o["Key"] for p in pages for o in p.get("Contents", []))


def _enable(elbv2, arn, bucket):
    return elbv2.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=[
        {"Key": "connection_logs.s3.enabled", "Value": "true"},
        {"Key": "connection_logs.s3.bucket", "Value": bucket},
        {"Key": "connection_logs.s3.prefix", "Value": _PREFIX},
    ])


def _balancer_settles(elbv2, arn, active, budget_s=600.0):
    """Poll DescribeLoadBalancers, backing off from 2 s, until it is active (or, else, gone)."""
    stop = time.monotonic() + budget_s
    nap = 2.0
    while True:
        try:
            state = elbv2.describe_load_balancers(
                LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
        except ClientError as exc:
            if active or exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return
        if active and state == "active":
            return
        if active and state == "failed":
            raise AssertionError(f"load balancer state {state!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"load balancer still {state!r} after {budget_s:.0f}s")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Connection logs are refused for a bucket that grants Elastic Load Balancing no write.

    Nothing is enabled or written; once the bucket policy grants the log-delivery principal, the
    same call succeeds and the load balancer writes its test file under the prefix.
    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-connection-logging.html
    """
    elbv2 = ctx.client("elbv2")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zones = sorted(net.subnets)[:2]
    assert len(zones) == 2, f"an internal load balancer needs two zones; network has {zones!r}"

    bucket = ctx.unique_name("sim2real-xsvc-connlog-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_cleanup_ignoring(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})

    sg_name = ctx.unique_name("sim2real-xsvc-connlog-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="sim2real internal load balancer, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": sg_name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_when_released(ec2, sg_id))

    lb_name = ctx.unique_name("sim2real-cl-")[:32]
    lb_arn = elbv2.create_load_balancer(
        Name=lb_name, Type="application", Scheme="internal",
        Subnets=[net.subnets[z] for z in zones], SecurityGroups=[sg_id],
        Tags=[{"Key": "sim2real", "Value": lb_name}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_cleanup_ignoring(lambda: _delete_load_balancer(elbv2, lb_arn),
                                     "LoadBalancerNotFound"))
    _balancer_settles(elbv2, lb_arn, active=True)

    off = {"connection_logs.s3.enabled": "false", "connection_logs.s3.bucket": "",
           "connection_logs.s3.prefix": ""}
    assert _attrs(elbv2, lb_arn) == off, f"a new load balancer reads {_attrs(elbv2, lb_arn)!r}"

    # Broken: the bucket has no policy at all, so the delivery principal cannot write.
    code, message = _refusal(lambda: _enable(elbv2, lb_arn, bucket))
    assert code == "InvalidConfigurationRequest", (
        f"refusal code {code!r}, expected 'InvalidConfigurationRequest'"
    )
    assert message.startswith("Access Denied for bucket: "), f"refusal message {message!r}"
    assert message.endswith(". Please check S3bucket permission"), f"refusal message {message!r}"
    assert bucket in message, "the refusal message does not name the refused bucket"
    assert _attrs(elbv2, lb_arn) == off, f"after the refusal {_attrs(elbv2, lb_arn)!r}"
    assert _keys(s3, bucket) == [], f"the refused call left objects: {_keys(s3, bucket)!r}"

    # Restore: grant only the documented log-delivery principal on this account's log path.
    partition = lb_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "logdelivery.elasticloadbalancing.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:{partition}:s3:::{bucket}/{_PREFIX}/AWSLogs/{ctx.account}/*",
    }]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    # A fresh bucket policy can take a moment to apply: bounded retry on the one refusal graded.
    for attempt in range(8):
        try:
            _enable(elbv2, lb_arn, bucket)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not _is_bucket_denial(err.get("Code"), err.get("Message"), bucket) or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))

    on = {"connection_logs.s3.enabled": "true", "connection_logs.s3.bucket": bucket,
          "connection_logs.s3.prefix": _PREFIX}
    assert _attrs(elbv2, lb_arn) == on, f"after the grant {_attrs(elbv2, lb_arn)!r}"
    test_key = f"{_PREFIX}/AWSLogs/{ctx.account}/{_TEST_FILE}"
    keys = _keys(s3, bucket)
    assert keys == [test_key], (
        f"bucket holds {len(keys)} object(s) {[k.rsplit('/', 1)[-1] for k in keys]!r}, "
        f"expected only {_PREFIX}/AWSLogs/<account>/{_TEST_FILE}"
    )

    # Logs go off before the bucket goes away.
    elbv2.modify_load_balancer_attributes(LoadBalancerArn=lb_arn, Attributes=[
        {"Key": "connection_logs.s3.enabled", "Value": "false"}])
    assert _attrs(elbv2, lb_arn)["connection_logs.s3.enabled"] == "false", (
        f"after disabling {_attrs(elbv2, lb_arn)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
