"""reboot-instances-dry-run-follows-a-tag-conditioned-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reboot-instances-dry-run-follows-a-tag-conditioned-policy"
GROUP = "dry-run"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "sim2real"
_GATE_KEY = "reboot-gate"
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the dry run was expected to answer with an error, but it returned {result!r}")


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, min(want, left - 120.0))


def _state(ec2, instance_id):
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0]["State"]["Name"] if res else None


def _wait_state(ctx, ec2, instance_id, wanted: str, budget_s: float) -> None:
    deadline = time.monotonic() + _budget(ctx, budget_s)
    while True:
        seen = _state(ec2, instance_id)
        if seen == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {wanted!r}; last state {seen!r}")
        time.sleep(2)


def _until_code(ctx, fn, want: str, budget_s: float = 120.0):
    """Repeat a dry run until it answers ``want``, for IAM and tag changes still propagating."""
    deadline = time.monotonic() + _budget(ctx, budget_s)
    delay = 1.0
    for _ in range(10):
        got = _refusal(fn)
        if got[0] == want or time.monotonic() > deadline:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    return got


def _settled(fn):
    """Call ``fn``, retrying while freshly issued session credentials are not yet recognised."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthFailure" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the session credentials were never accepted")


def _network(ctx, ec2, tag_value: str):
    """A VPC, one subnet in a zone that offers the instance type, and a security group."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": tag_value}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.4.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(GroupName=tag_value, Description="reboot dry run",
                                      VpcId=vpc_id, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    return subnet_id, sg_id


def _role(ctx, iam, name: str, partition: str) -> str:
    """A role this account may assume, allowed RebootInstances only on instances tagged open."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": _TAG_KEY, "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "ec2:RebootInstances",
        "Resource": f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_GATE_KEY}": "open"}}}]}
    iam.put_role_policy(RoleName=name, PolicyName="reboot-when-open",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="reboot-when-open"),
                             "NoSuchEntity"))
    return arn


def _assume(ctx, sts, arn: str, session: str) -> dict:
    """Credentials for the role, retried while its trust policy is still propagating."""
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=session)["Credentials"]
            return {"aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the role could not be assumed")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RebootInstances dry run evaluates the caller's policy against the instance's tags: it answers
    DryRunOperation while the tag matches, UnauthorizedOperation once it does not, and the
    same request without DryRun then succeeds.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-rebootdry-")
    subnet_id, sg_id = _network(ctx, ec2, name)
    # The partition comes from the caller, so the ARNs hold in every partition.
    role_arn = _role(ctx, iam, name, sts.get_caller_identity()["Arn"].split(":")[1])
    partition = role_arn.split(":")[1]
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        SecurityGroupIds=[sg_id],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": _TAG_KEY, "Value": name},
                                                  {"Key": _GATE_KEY, "Value": "open"}]},
            {"ResourceType": "volume", "Tags": [{"Key": _TAG_KEY, "Value": name}]},
        ],
    )["Instances"]
    instance_id = launched[0]["InstanceId"]

    def _terminate(i=instance_id):
        ec2.terminate_instances(InstanceIds=[i])
        _wait_state(ctx, ec2, i, "terminated", 600.0)

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"), holds_earlier=True)
    assert _INSTANCE_ID.fullmatch(instance_id), f"RunInstances returned instance id {instance_id!r}"
    _wait_state(ctx, ec2, instance_id, "running", 600.0)

    session = ctx.unique_name("dry-")
    caller = ctx.client("ec2", creds=_assume(ctx, sts, role_arn, session))
    assumed_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/{session}"
    instance_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:instance/{instance_id}"

    def dry():
        return _settled(lambda: caller.reboot_instances(InstanceIds=[instance_id], DryRun=True))

    allowed = _until_code(ctx, dry, "DryRunOperation")
    assert allowed == _DRY_RUN, f"dry run while the tag matches: expected {_DRY_RUN!r}, got {allowed!r}"

    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": _GATE_KEY, "Value": "closed"}])
    denied = _until_code(ctx, dry, "UnauthorizedOperation")
    prefix = (f"You are not authorized to perform this operation. User: {assumed_arn} is not "
              f"authorized to perform: ec2:RebootInstances on resource: {instance_arn} because no "
              f"identity-based policy allows the ec2:RebootInstances action.")
    marker = " Encoded authorization failure message: "
    code, message = denied
    assert code == "UnauthorizedOperation", (
        f"dry run once the tag no longer matches: expected UnauthorizedOperation, got {denied!r}"
    )
    # The authorization link between the sentence and the encoded detail is minted per request.
    encoded = (message or "").rpartition(marker)[2]
    assert encoded and message.startswith(prefix) and message.endswith(marker + encoded), (
        f"dry run once the tag no longer matches: expected a message opening {prefix!r} and ending "
        f"with the encoded detail, got {message!r}"
    )
    decoded = json.loads(sts.decode_authorization_message(EncodedMessage=encoded)["DecodedMessage"])
    verdict = (decoded.get("allowed"), decoded.get("context", {}).get("action"),
               decoded.get("context", {}).get("resource"))
    assert verdict == (False, "RebootInstances", instance_arn), (
        f"the encoded detail must decode to a denied RebootInstances on the instance, got "
        f"allowed/action/resource {verdict!r}"
    )

    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": _GATE_KEY, "Value": "open"}])
    again = _until_code(ctx, dry, "DryRunOperation")
    assert again == _DRY_RUN, f"dry run after the tag is restored: expected {_DRY_RUN!r}, got {again!r}"

    rebooted = _settled(lambda: caller.reboot_instances(InstanceIds=[instance_id]))
    assert rebooted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the same request without DryRun must succeed, got {rebooted['ResponseMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
