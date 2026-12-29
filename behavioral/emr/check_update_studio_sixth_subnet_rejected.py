"""update-studio-sixth-subnet-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-studio-sixth-subnet-rejected"
GROUP = "studios"
SERVICES = ["emr"]

_TAG = {"Key": "sim2real", "Value": "update-studio-sixth-subnet-rejected"}
_NET_CIDR = "10.74.0.0/16"
_SUBNET_CIDRS = ["10.74.1.0/24", "10.74.2.0/24", "10.74.3.0/24", "10.74.4.0/24", "10.74.5.0/24", "10.74.6.0/24"]

# Studio's refusal while the caller's access key is not yet known to its backend.
_UNSEEN_KEY = "The AWS Access Key Id you provided does not exist in our records."

# The refusals CreateStudio returns while a new role, its inline policy or the caller's key is
# not yet visible to the Studio backend.
_PROPAGATION_HINTS = (
    _UNSEEN_KEY,
    "does not have permissions to assume role",
    "'ServiceRole' does not have permission to access the 'S3 Location'",
)

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(ec2, op, **ident):
    """Delete a network resource, waiting out DependencyViolation with a bounded backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _new_vpc(ec2, tag_spec):
    """CreateVpc, waiting with a bounded backoff while the Region's VPC quota is held by others."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ec2.create_vpc(CidrBlock=_NET_CIDR, TagSpecifications=tag_spec)["Vpc"]["VpcId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "VpcLimitExceeded" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError("CreateVpc retries ended without a VPC")


def _network(ctx, ec2, subnet_cidrs):
    """One tagged VPC with a subnet per CIDR spread over the zones, and the studio's two security groups."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = _new_vpc(ec2, spec("vpc"))
    ctx.on_cleanup(_teardown(lambda: _until_gone(ec2, "delete_vpc", VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers fewer than two available zones: {zones!r}"
    subnets = []
    for i, cidr in enumerate(subnet_cidrs):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zones[i % len(zones)],
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _until_gone(ec2, "delete_subnet", SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    groups = []
    for role in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-studio-{role}-"),
            Description=f"studio {role} group",
            VpcId=vpc,
            TagSpecifications=spec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: _until_gone(ec2, "delete_security_group", GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups.append(gid)
    return vpc, subnets, groups[0], groups[1]


def _bucket(ctx, s3):
    """An empty bucket for the studio's default S3 location."""
    name = ctx.unique_name("sim2real-studio-files-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _empty_and_delete(s3, name):
    """Delete every object CreateStudio's access probe left, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise AssertionError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]!r}")
    s3.delete_bucket(Bucket=name)


def _service_role(ctx, iam, bucket):
    """A Studio service role with an inline policy scoped to the studio's bucket."""
    name = ctx.unique_name("sim2real-studio-svc-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="studio-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                            "s3:GetEncryptionConfiguration"],
                 "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
                {"Effect": "Allow",
                 "Action": ["ec2:DescribeSubnets", "ec2:DescribeVpcs",
                            "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkInterfaces"],
                 "Resource": "*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="studio-access"), "NoSuchEntity"))
    return arn


def _create_studio(ctx, emr, *, name, vpc, subnets, workspace_sg, engine_sg, role_arn, bucket):
    """CreateStudio, retrying only the refusals of a role, policy or key not yet visible."""
    delay = 2.0
    for attempt in range(10):
        try:
            sid = emr.create_studio(
                Name=name, AuthMode="IAM", VpcId=vpc, SubnetIds=subnets, ServiceRole=role_arn,
                WorkspaceSecurityGroupId=workspace_sg, EngineSecurityGroupId=engine_sg,
                DefaultS3Location=f"s3://{bucket}/workspaces/", Tags=[_TAG],
            )["StudioId"]
            break
        except ClientError as exc:
            msg = exc.response.get("Error", {}).get("Message", "")
            if not any(hint in msg for hint in _PROPAGATION_HINTS) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    ctx.on_cleanup(_teardown(lambda: _delete_studio(emr, sid), "ResourceNotFoundException"))
    return sid


def _delete_studio(emr, studio_id):
    """DeleteStudio, then wait until DescribeStudio no longer finds it."""
    emr.delete_studio(StudioId=studio_id)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"studio {studio_id!r} still described 120 s after DeleteStudio")


def _update(emr, **kwargs):
    """UpdateStudio, retrying only the refusal Studio gives while it cannot see the caller's key."""
    delay = 2.0
    for attempt in range(6):
        try:
            return emr.update_studio(**kwargs)
        except ClientError as exc:
            msg = exc.response.get("Error", {}).get("Message", "")
            if _UNSEEN_KEY not in msg or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _subnets_until(emr, studio_id, want, budget_s=60.0):
    """The studio's subnet set, polled until it equals ``want`` or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = set(emr.describe_studio(StudioId=studio_id)["Studio"]["SubnetIds"])
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; an accepted request fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message", "")
    raise AssertionError(f"expected the request to be refused, it returned {result!r}")


def _studio_refusal(text, actual):
    """``text`` in the envelope the Studio backend adds; only its own request id is read back."""
    found = re.search(r"Request ID: ([0-9a-f-]+);", actual or "")
    rid = found.group(1) if found else "<none>"
    return (
        f"{text} (Service: AWSEditors; Status Code: 400; Error Code: InvalidRequestException; "
        f"Request ID: {rid}; Proxy: null)"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStudio refuses a SubnetIds list of six, one past the five a studio can hold, and
    leaves the subnets as they were; the same studio then accepts five.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_UpdateStudio.html
    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-manage-studio.html
    """
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    vpc, subnets, workspace_sg, engine_sg = _network(ctx, ec2, _SUBNET_CIDRS)
    studio = _create_studio(ctx, emr, name=ctx.unique_name("sim2real-studio-"), vpc=vpc,
                            subnets=[subnets[0]], workspace_sg=workspace_sg,
                            engine_sg=engine_sg, role_arn=role_arn, bucket=bucket)

    code, message = _refused(lambda: _update(emr, StudioId=studio, SubnetIds=subnets))
    assert code == "InvalidRequestException", f"six subnets gave code {code!r}: {message!r}"
    expected = _studio_refusal("At most 5 subnets can be associated with an EMR studio.", message)
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    unchanged = set(emr.describe_studio(StudioId=studio)["Studio"]["SubnetIds"])
    assert unchanged == {subnets[0]}, (
        f"a refused update must keep the one subnet the studio had, got {unchanged!r}"
    )

    _update(emr, StudioId=studio, SubnetIds=subnets[:5])
    five = _subnets_until(emr, studio, set(subnets[:5]))
    assert five == set(subnets[:5]), (
        f"five subnets must be accepted and all associated, got {sorted(five)!r}"
    )
    assert subnets[5] not in five, f"the sixth subnet must not be associated, got {sorted(five)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
