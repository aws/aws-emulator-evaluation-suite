"""send-command-to-an-instance-without-the-ssm-role-rejected-invalid-instance-id."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "send-command-to-an-instance-without-the-ssm-role-rejected-invalid-instance-id"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

#: SSM agent registration for the control instance. Declared above 300 s so the suite's wrapper is
#: lifted by `behavioral_validate._suite_has_slow_checks` rather than by any flag.
_SSM_ONLINE_DEADLINE_S = 600


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Two identical running instances differ only in IAM instance profile: the one with no profile
    never appears in the SSM inventory and SendCommand against it is rejected InvalidInstanceId
    with the exact message AWS returns and creates no invocation; its managed twin runs the command.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    az = _usable_az(ec2, "t3.micro", net.availability_zones)
    subnet = net.subnets[az]
    sg = _group(ctx, ec2, net.vpc_id)

    profile = _ssm_role(ctx, ctx.client("iam"))
    managed = _launch(ctx, ec2, subnet, [sg], profile)
    plain = _launch(ctx, ec2, subnet, [sg], None)
    assert managed != plain, "the two instances must be distinct"

    # The barrier: the control instance is registered and Online at the moment the absence below is
    # asserted, so "the inventory is empty" cannot mean "the inventory has not caught up".
    _wait_online(ssm, managed)
    absent = ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [plain]}])["InstanceInformationList"]
    assert absent == [], (
        f"an instance with no SSM role must never enter the SSM inventory; "
        f"describe_instance_information returned {absent!r}"
    )
    assert _instance(ec2, plain)["State"]["Name"] == "running", (
        f"the unregistered instance is nonetheless RUNNING — the absence is about the role, not "
        f"about the instance; got {_instance(ec2, plain)['State']!r}"
    )
    assert (_instance(ec2, plain).get("IamInstanceProfile") or {}) == {}, (
        f"the unregistered instance must carry no instance profile; got "
        f"{_instance(ec2, plain).get('IamInstanceProfile')!r}"
    )

    # Break exactly one thing: send the same command to the instance with no role.
    got = _error(lambda: ssm.send_command(
        InstanceIds=[plain], DocumentName="AWS-RunShellScript",
        Parameters={"commands": ["echo sim2real"]}))
    assert got == ("InvalidInstanceId", "Instances not in a valid state for account"), (
        f"SendCommand against an instance SSM does not manage is rejected InvalidInstanceId with "
        f"the fixed message; got {got!r}"
    )

    # The effect is ABSENT: no invocation was created for it.
    invocations = _invocations_for(ssm, plain)
    assert invocations == [], (
        f"the rejected SendCommand must create no invocation; list_command_invocations returned "
        f"{invocations!r}"
    )

    # Positive control in the same file: the identical command on the managed instance runs.
    out = _run_shell(ssm, managed, ["echo sim2real"])
    assert out.strip() == "sim2real", (
        f"the control instance must run the same document and return its stdout; got {out!r}"
    )
    control_invocations = _invocations_for(ssm, managed)
    assert len(control_invocations) == 1, (
        f"exactly one invocation exists for the managed instance; got {control_invocations!r}"
    )


def _error(fn) -> tuple[str, str | None]:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _usable_az(ec2, instance_type: str, zones: list[str]) -> str:
    """The first of ``zones`` that is available and offers ``instance_type``."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered and z["ZoneName"] in zones)
    assert usable, (
        f"no available AZ of {zones!r} offers {instance_type!r}; offerings were {sorted(offered)!r}"
    )
    return usable[0]


def _group(ctx, ec2, vpc_id: str) -> str:
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-ssmdiff-"),
        Description="sim2real reference-architectures shared group for the ssm differential",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=gid))
    return gid


def _al2023_ami(ctx) -> str:
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _ssm_role(ctx, iam) -> str:
    arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    name = ctx.unique_name("sim2real-scn-ec2ssm-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=name))
    iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    ctx.on_cleanup(lambda: ctx.client("iam").detach_role_policy(RoleName=name, PolicyArn=arn))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(lambda: ctx.client("iam").delete_instance_profile(InstanceProfileName=name))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(lambda: ctx.client("iam").remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name))
    return name


def _launch(ctx, ec2, subnet: str, groups: list[str], profile: str | None) -> str:
    from botocore.exceptions import ClientError

    kwargs = dict(ImageId=_al2023_ami(ctx), InstanceType="t3.micro", MinCount=1, MaxCount=1,
                  SubnetId=subnet, SecurityGroupIds=groups,
                  MetadataOptions={"HttpTokens": "required"},
                  TagSpecifications=[{"ResourceType": "instance",
                                      "Tags": [{"Key": "sim2real",
                                                "Value": "reference-architectures"}]}])
    if profile:
        kwargs["IamInstanceProfile"] = {"Name": profile}
    deadline = time.monotonic() + _SSM_ONLINE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            iid = ec2.run_instances(**kwargs)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValue":
                raise
            time.sleep(6)
    else:
        raise AssertionError(
            f"RunInstances never accepted the instance profile within {_SSM_ONLINE_DEADLINE_S}s; "
            f"last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _terminate(ctx, [iid]))
    ec2.get_waiter("instance_running").wait(InstanceIds=[iid])
    return iid


def _terminate(ctx, ids: list[str]) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(InstanceIds=ids)


def _instance(ec2, iid: str) -> dict:
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=[iid]):
        found.extend(i for r in page["Reservations"] for i in r["Instances"])
    assert len(found) == 1, f"describe_instances returned {len(found)} rows for {iid!r}"
    return found[0]


def _wait_online(ssm, iid: str) -> None:
    deadline = time.monotonic() + _SSM_ONLINE_DEADLINE_S
    last: list = []
    while time.monotonic() < deadline:
        last = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [iid]}])["InstanceInformationList"]
        if last and last[0]["PingStatus"] == "Online":
            return
        time.sleep(10)
    raise AssertionError(
        f"instance {iid!r} never reached PingStatus Online within {_SSM_ONLINE_DEADLINE_S}s — an "
        f"instance provisioned but unreachable over its own control channel is a FAILURE, not an "
        f"environment limit. Last inventory: {last!r}"
    )


def _invocations_for(ssm, iid: str) -> list[str]:
    out: list[str] = []
    for page in ssm.get_paginator("list_command_invocations").paginate(InstanceId=iid):
        out.extend(i["CommandId"] for i in page["CommandInvocations"])
    return sorted(out)


def _run_shell(ssm, iid: str, commands: list[str]) -> str:
    from botocore.exceptions import ClientError

    cid = ssm.send_command(InstanceIds=[iid], DocumentName="AWS-RunShellScript",
                           Parameters={"commands": commands})["Command"]["CommandId"]
    deadline = time.monotonic() + 300.0
    inv = None
    while time.monotonic() < deadline:
        try:
            inv = ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            time.sleep(5)
            continue
        if inv["Status"] in ("Success", "Failed", "TimedOut", "Cancelled"):
            break
        time.sleep(5)
    assert inv is not None and inv["Status"] == "Success", (
        f"the control command must reach the terminal state Success; got "
        f"{inv and inv['Status']!r} with stderr {inv and inv.get('StandardErrorContent')!r}"
    )
    return inv["StandardOutputContent"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
