"""vscan-inventory-omits-a-host-whose-profile-role-lacks-the-ssm-core-policy-until-it-is-attached."""
from __future__ import annotations

import datetime
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vscan-inventory-omits-a-host-whose-profile-role-lacks-the-ssm-core-policy-until-it-is-attached"
GROUP = "guest-execution"
SERVICES = ["ec2", "ssm"]

# ===== helpers =====

_INSTANCE_TYPE = "t3.micro"
_SSM_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AL2_LATEST_PARAM = "/aws/service/ami-amazon-linux-latest/amzn2-ami-hvm-x86_64-gp2"
_AL2_NAME_GLOB = "amzn2-ami-hvm-2.0.*-x86_64-gp2"
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")
_TERMINAL = ("Success", "Cancelled", "TimedOut", "Failed", "Cancelling")
#: Deadline for an SSM agent on a fresh host to report Online; above 300 s, so the suite's
#: per-check budget is raised. A host that never registers fails the check.
_SSM_ONLINE_DEADLINE_S = 600


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _call_with_retry(fn, codes=_THROTTLE, retries=40, delay=5.0):
    """Retry ONLY the named refusals (throttling, a fresh instance profile not yet usable)."""
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if _code(exc) in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    """Poll probe() until predicate(result); AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(interval_s)


def _delete_with_retry(fn, *, gone=(), busy=("DependencyViolation", "InvalidParameterDependency"),
                       attempts=40, delay=5.0):
    """Delete, tolerating 'already gone' and retrying 'still referenced'."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = _code(exc)
            if code in gone:
                return None
            if code in busy and attempt < attempts - 1:
                time.sleep(delay)
                continue
            raise


def _usable_az(ec2, instance_type=_INSTANCE_TYPE, within=None):
    """An AZ that is BOTH 'available' and offers instance_type — neither call answers both —
    restricted to `within` when given."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and (within is None or z["ZoneName"] in within))
    assert usable, f"no available AZ offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, scenario):
    """The run's shared network (public subnets routed to an internet gateway, public addresses on
    launch) and an egress-only security group of this check's own in it."""
    ec2 = ctx.client("ec2")
    shared = ctx.network()
    az = _usable_az(ec2, within=shared.availability_zones)
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-vscan-"), VpcId=shared.vpc_id,
        Description="sim2real vscan egress only",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": scenario}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_security_group(GroupId=sg_id),
                                              gone=("InvalidGroup.NotFound",)))
    return {"vpc": shared.vpc_id, "subnet": shared.subnets[az], "sg": sg_id, "az": az}


def _instance_profile(ctx, scenario):
    """An instance profile whose role carries AmazonSSMManagedInstanceCore."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-vscan-")
    trust = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":'
             '{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}')
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                    Description="sim2real vscan managed instance role",
                    Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_role():
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise
        _delete_with_retry(lambda: iam.delete_role(RoleName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_profile():
        _delete_with_retry(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name), gone=("NoSuchEntity",),
            busy=("DeleteConflict",))
        _delete_with_retry(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


def _ts(value):
    """An EC2 ISO-8601 timestamp ('2025-07-01T00:00:00.000Z') as an aware datetime."""
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def _deprecated_al2_ami(ec2):
    """A DEPRECATED Amazon Linux 2 AMI, resolved the way a caller who knows it is deprecated must:
    DescribeImages with IncludeDeprecated=True, because the default listing hides it.

    A region-specific AMI id would pin the check to one region. It
    derives one instead, so the check runs in any region: among Amazon-owned
    amzn2-ami-hvm-*-x86_64-gp2 images whose DeprecationTime has passed, the newest one created
    between 300 and 540 days ago — old enough that its bundled SSM agent has been superseded, new
    enough to still boot and register.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    images = ec2.describe_images(
        Owners=["amazon"], IncludeDeprecated=True,
        Filters=[{"Name": "name", "Values": [_AL2_NAME_GLOB]},
                 {"Name": "state", "Values": ["available"]}])["Images"]
    picked = [i for i in images
              if i.get("DeprecationTime") and _ts(i["DeprecationTime"]) < now
              and 300 <= (now - _ts(i["CreationDate"])).days <= 540]
    assert picked, (
        f"no deprecated Amazon Linux 2 AMI created 300-540 days ago in this region; IncludeDeprecated "
        f"listed {len(images)} {_AL2_NAME_GLOB!r} images"
    )
    return max(picked, key=lambda i: i["CreationDate"])


def _instance(ec2, instance_id):
    try:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if _code(exc) == "InvalidInstanceID.NotFound":
            return None
        raise
    if not resv or not resv[0].get("Instances"):
        return None
    return resv[0]["Instances"][0]


def _state(ec2, instance_id):
    inst = _instance(ec2, instance_id)
    return "__gone__" if inst is None else inst["State"]["Name"]


def _terminate_and_wait(ec2, instance_id, timeout_s=600):
    """Terminate and wait for 'terminated' — the security group's deletion depends on it."""
    try:
        _call_with_retry(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    except ClientError as exc:
        if _code(exc) != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _state(ec2, instance_id) in ("terminated", "__gone__"):
            return
        time.sleep(5)
    raise RuntimeError(f"instance {instance_id} did not reach 'terminated' in {timeout_s}s")


def _launch(ctx, *, ami, subnet_id, sg_id, scenario, profile_name=None, **extra):
    """RunInstances with the instance AND its volumes tagged at launch; cleanup registered by the
    caller immediately after. InvalidParameterValue is retried because a fresh instance profile is
    not usable by RunInstances for several seconds after AddRoleToInstanceProfile."""
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": scenario}]
    kw = dict(extra)
    if profile_name is not None:
        kw["IamInstanceProfile"] = {"Name": profile_name}
    resv = _call_with_retry(
        lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            SubnetId=subnet_id, SecurityGroupIds=[sg_id],
            TagSpecifications=[{"ResourceType": rt, "Tags": tag} for rt in ("instance", "volume")],
            **kw),
        codes=_THROTTLE + ("InvalidParameterValue",), retries=40, delay=5.0)
    return resv["Instances"][0]


def _info(ctx, instance_id):
    """The instance's SSM InstanceInformation row, or None — filtered server-side, then matched."""
    rows = ctx.client("ssm").describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
    rows = [r for r in rows if r.get("InstanceId") == instance_id]
    return rows[0] if rows else None


def _wait_online(ctx, instance_id, timeout_s=_SSM_ONLINE_DEADLINE_S):
    """Wait for the SSM agent on this host to report Online. Never registering is a FAIL."""
    return _poll(lambda: _info(ctx, instance_id),
                 lambda i: i is not None and i.get("PingStatus") == "Online",
                 timeout_s=timeout_s, interval_s=10.0,
                 what=f"the SSM agent on {instance_id} coming Online")


def _run_shell(ctx, instance_id, commands, *, what, timeout_s=420):
    """Send commands to the guest and return the terminal invocation record."""
    ssm = ctx.client("ssm")
    sent = _call_with_retry(lambda: ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": commands}, TimeoutSeconds=300,
        Comment="sim2real vscan probe"))
    command_id = sent["Command"]["CommandId"]

    def _inv():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "InvocationDoesNotExist":
                return None
            raise

    return _poll(_inv, lambda i: i is not None and i.get("Status") in _TERMINAL,
                 timeout_s=timeout_s, interval_s=5.0,
                 what=f"{what}: invocation {command_id} reaching a terminal status")


def _marker(stdout, marker):
    """The text after `marker` on the LAST line that starts with it, or None."""
    value = None
    for line in stdout.splitlines():
        if line.startswith(marker + " "):
            value = line[len(marker) + 1:].strip()
        elif line.strip() == marker:
            value = ""
    return value


def _version_key(v):
    """'3.3.1142.0' -> (3, 3, 1142, 0), for ordering agent versions numerically, not lexically."""
    return tuple(int(p) for p in v.split("."))


# ===== end helpers =====


_DHMC_SETTING = "/ssm/managed-instance/default-ec2-instance-management-role"
#: How long the under-privileged host must stay absent AFTER its fully-privileged sibling is Online.
_ABSENCE_WINDOW_S = 60
#: Deadline for the repaired host to register once its role carries the policy.
_REPAIR_DEADLINE_S = 900


@tags("axis:negative-delivery", "cap:c5", "concern:e2e", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A host whose instance profile role lacks AmazonSSMManagedInstanceCore stays out of DescribeInstanceInformation
    while a sibling with the policy comes Online; attaching the policy to that role and rebooting registers the same host."""
    scenario = "vscan-role-without-core"
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    setting = ssm.get_service_setting(SettingId=_DHMC_SETTING)["ServiceSetting"]
    assert setting.get("SettingValue") in ("$None", "", None), (
        f"this check needs Default Host Management Configuration off; {_DHMC_SETTING} is "
        f"{setting.get('SettingValue')!r}"
    )
    net = _network(ctx, scenario)
    full = _instance_profile(ctx, scenario)
    weak = _profile_without_core_policy(ctx, scenario)
    ami = ssm.get_parameter(Name=_AL2_LATEST_PARAM)["Parameter"]["Value"]

    managed = _launch(ctx, ami=ami, subnet_id=net["subnet"], sg_id=net["sg"], scenario=scenario,
                      profile_name=full)["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, managed))
    starved = _launch(ctx, ami=ami, subnet_id=net["subnet"], sg_id=net["sg"], scenario=scenario,
                      profile_name=weak)["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, starved))

    _wait_online(ctx, managed)
    live = _poll(lambda: _instance(ec2, starved), lambda i: i is not None and i["State"]["Name"] == "running",
                 timeout_s=300, what=f"the under-privileged instance {starved} running")
    assert live["IamInstanceProfile"]["Arn"].endswith("/" + weak), (
        f"the under-privileged host should carry profile {weak!r}, carries {live.get('IamInstanceProfile')!r}"
    )

    deadline = time.monotonic() + _ABSENCE_WINDOW_S
    while time.monotonic() < deadline:
        assert _info(ctx, managed) is not None, f"the managed control {managed!r} left the inventory"
        row = _info(ctx, starved)
        assert row is None, (
            f"a host whose role lacks the SSM core policy must not be managed, but the inventory lists {row!r}"
        )
        time.sleep(2)

    iam.attach_role_policy(RoleName=weak, PolicyArn=_SSM_CORE_POLICY)
    # A full power cycle, not a soft reboot, is what makes the agent re-attempt registration.
    _call_with_retry(lambda: ec2.stop_instances(InstanceIds=[starved]))
    _poll(lambda: _state(ec2, starved), lambda s: s == "stopped", timeout_s=300, interval_s=10.0,
          what=f"the under-privileged instance {starved} reaching 'stopped'")
    _call_with_retry(lambda: ec2.start_instances(InstanceIds=[starved]),
                     codes=_THROTTLE + ("IncorrectInstanceState",))
    _poll(lambda: _state(ec2, starved), lambda s: s == "running", timeout_s=300, interval_s=10.0,
          what=f"the under-privileged instance {starved} returning to 'running'")
    info = _wait_online(ctx, starved, timeout_s=_REPAIR_DEADLINE_S)
    assert info["InstanceId"] == starved, f"the repaired host registered as {info!r}"


def _profile_without_core_policy(ctx, scenario):
    """An instance profile whose role trusts EC2 but carries no policy; the role name equals the profile name."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-vscan-weak-")
    trust = ('{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":'
             '{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}')
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                    Description="sim2real vscan role without the SSM core policy",
                    Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_role():
        try:
            iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE_POLICY)
        except ClientError as exc:
            if _code(exc) != "NoSuchEntity":
                raise
        _delete_with_retry(lambda: iam.delete_role(RoleName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_role)
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": scenario}])

    def _drop_profile():
        _delete_with_retry(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name), gone=("NoSuchEntity",), busy=("DeleteConflict",))
        _delete_with_retry(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                           gone=("NoSuchEntity",), busy=("DeleteConflict",))

    ctx.on_cleanup(_drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
