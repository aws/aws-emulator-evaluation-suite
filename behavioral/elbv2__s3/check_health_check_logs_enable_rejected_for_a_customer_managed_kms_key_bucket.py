"""health-check-logs-enable-rejected-for-a-customer-managed-kms-key-bucket."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-check-logs-enable-rejected-for-a-customer-managed-kms-key-bucket"
GROUP = "health-check-logs"
SERVICES = ["elbv2", "s3"]

_TAG = {"Key": "sim2real", "Value": "health-check-logs-kms-bucket"}
_DELIVERY_PRINCIPAL = "logdelivery.elasticloadbalancing.amazonaws.com"
_TEST_FILE = "ELBHealthCheckLogTestFile"
_PREFIX = "health"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _retire_network_piece(fn, *not_found: str):
    """Delete one VPC piece, waiting out the load balancer's interfaces as they detach."""

    def run() -> None:
        pause = 2.0
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run


def _encryption(algorithm: str, key: str | None = None) -> dict:
    rule = {"SSEAlgorithm": algorithm}
    if key:
        rule["KMSMasterKeyID"] = key
    return {"Rules": [{"ApplyServerSideEncryptionByDefault": rule}]}


def _own_key(ctx, kms) -> str:
    """A customer managed key under the default key policy, scheduled for deletion last."""
    key = kms.create_key(
        Description="sim2real health check log bucket key",
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7),
        "NotFoundException"))
    return key


def _log_bucket(ctx, s3, algorithm: str, key: str | None = None) -> str:
    """A private bucket with the given default encryption, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-xsvc-hck-")
    args = {"Bucket": name}
    # A bucket in us-east-1 takes no LocationConstraint; every other Region names itself.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_encryption(
        Bucket=name, ServerSideEncryptionConfiguration=_encryption(algorithm, key))
    return name


def _grant_delivery(s3, bucket, partition, account) -> None:
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _DELIVERY_PRINCIPAL},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{_PREFIX}/AWSLogs/{account}/*",
        }],
    }))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _private_subnets(ctx, ec2) -> list[str]:
    """A VPC of this check's own with one subnet in each of two available zones."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_retire_network_piece(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"a load balancer needs two zones; {ctx.region} offers {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.64.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_retire_network_piece(
            lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _internal_alb(ctx, elb, subnets) -> dict:
    """An internal Application Load Balancer, deleted and waited out at the end."""
    name = ctx.unique_name("sim2real-xsvc-")[:32].rstrip("-")
    lb = elb.create_load_balancer(
        Name=name, Subnets=subnets, Scheme="internal", Type="application", Tags=[_TAG]
    )["LoadBalancers"][0]
    arn = lb["LoadBalancerArn"]

    def _gone() -> bool:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[arn])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return True
            raise
        return False

    def _delete() -> None:
        elb.delete_load_balancer(LoadBalancerArn=arn)
        _until(_gone, bool, budget_s=300, what="the load balancer disappearing")

    ctx.on_cleanup(_teardown(_delete, "LoadBalancerNotFound"))
    state = _until(
        lambda: elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"],
        lambda s: s["Code"] in ("active", "failed"),
        budget_s=600, what="the load balancer finishing provisioning",
    )
    assert state["Code"] == "active", f"the load balancer ended provisioning as {state!r}"
    return lb


def _attributes(elb, arn) -> dict:
    rows = elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in rows}


def _keys(s3, bucket) -> list[str]:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(out)


def _enable(elb, arn, bucket):
    return elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=[
        {"Key": "health_check_logs.s3.enabled", "Value": "true"},
        {"Key": "health_check_logs.s3.bucket", "Value": bucket},
        {"Key": "health_check_logs.s3.prefix", "Value": _PREFIX},
    ])


def _enabled_after_restore(elb, arn, bucket):
    """The identical enable, retried only on the refusal while the new default encryption lands."""
    pause = 2.0
    for attempt in range(10):
        try:
            return _enable(elb, arn, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidConfigurationRequest" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Enabling health check logs onto a bucket whose default encryption is a customer managed KMS
    key is refused with logging left off and no test file; on SSE-S3 the same call is accepted.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-health-check-logging.html
    """
    elb = ctx.client("elbv2")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")

    key = _own_key(ctx, ctx.client("kms"))
    kms_bucket = _log_bucket(ctx, s3, "aws:kms", key)
    plain_bucket = _log_bucket(ctx, s3, "AES256")
    lb = _internal_alb(ctx, elb, _private_subnets(ctx, ec2))
    arn = lb["LoadBalancerArn"]
    partition = arn.split(":")[1]
    for bucket in (kms_bucket, plain_bucket):
        _grant_delivery(s3, bucket, partition, ctx.account)
    test_key = f"{_PREFIX}/AWSLogs/{ctx.account}/{_TEST_FILE}"

    got = _refusal(lambda: _enable(elb, arn, kms_bucket))
    want = ("InvalidConfigurationRequest",
            f"Access Denied for bucket: {kms_bucket}. Please check S3bucket permission")
    assert got == want, f"enabling onto the KMS-encrypted bucket was refused with {got!r}, expected {want!r}"

    after_refusal = _attributes(elb, arn)
    unchanged = (after_refusal.get("health_check_logs.s3.enabled"),
                 after_refusal.get("health_check_logs.s3.bucket"))
    assert unchanged == ("false", ""), (
        f"after the refusal health check logging reads (enabled, bucket) {unchanged!r}, expected ('false', '')"
    )
    assert _keys(s3, kms_bucket) == [], (
        f"the refused bucket holds {_keys(s3, kms_bucket)!r}; no test file may be written to it"
    )

    _enable(elb, arn, plain_bucket)
    control = _attributes(elb, arn)
    assert (control.get("health_check_logs.s3.enabled"), control.get("health_check_logs.s3.bucket")) == (
        "true", plain_bucket), (
        f"the SSE-S3 control left health check logging as {control.get('health_check_logs.s3.enabled')!r} "
        f"on {control.get('health_check_logs.s3.bucket')!r}, expected 'true' on the SSE-S3 bucket"
    )
    _until(lambda: _keys(s3, plain_bucket), lambda ks: ks == [test_key], budget_s=120,
           what=f"the test file appearing in the SSE-S3 bucket at {test_key!r}")

    s3.put_bucket_encryption(Bucket=kms_bucket, ServerSideEncryptionConfiguration=_encryption("AES256"))
    _enabled_after_restore(elb, arn, kms_bucket)
    restored = _attributes(elb, arn)
    assert (restored.get("health_check_logs.s3.enabled"), restored.get("health_check_logs.s3.bucket")) == (
        "true", kms_bucket), (
        f"after switching the bucket to SSE-S3 logging reads "
        f"{restored.get('health_check_logs.s3.enabled')!r} on {restored.get('health_check_logs.s3.bucket')!r}, "
        f"expected 'true' on the formerly refused bucket"
    )
    _until(lambda: _keys(s3, kms_bucket), lambda ks: ks == [test_key], budget_s=120,
           what=f"the test file appearing in the formerly refused bucket at {test_key!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
