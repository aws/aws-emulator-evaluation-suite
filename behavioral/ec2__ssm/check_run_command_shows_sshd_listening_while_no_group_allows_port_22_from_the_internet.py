"""run-command-shows-sshd-listening-while-no-group-allows-port-22-from-the-internet."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "run-command-shows-sshd-listening-while-no-group-allows-port-22-from-the-internet"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

#: SSM agent registration plus one command round trip. Declared above 300 s so
#: `behavioral_validate._suite_has_slow_checks` lifts the suite's wrapper — never an env flag.
_SSM_ONLINE_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Run Command's stdout from inside the instance shows sshd LISTENing on port 22 and active,
    while no security group attached to that instance allows 22 from 0.0.0.0/0 — so the layer that
    blocks external SSH is the security group, not the host, not an absent listener.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    vpc_id, vpc_cidr, subnet = _usable_subnet(ctx, ec2, "t3.micro")

    sgs = {}
    for kind, desc in (("noingress", "no ingress at all"), ("vpcssh", "ssh from the vpc cidr")):
        sgs[kind] = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-{kind}-"),
            Description=f"sim2real reference-architectures {desc}", VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
        )["GroupId"]
        ctx.on_cleanup(lambda g=sgs[kind]: ctx.client("ec2").delete_security_group(GroupId=g))
    ec2.authorize_security_group_ingress(GroupId=sgs["vpcssh"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": vpc_cidr, "Description": "Allow SSH from VPC CIDR"}]}])

    profile = _ssm_role(ctx, ctx.client("iam"))
    iid = _launch(ctx, ec2, subnet, sorted(sgs.values()), profile)
    _wait_online(ssm, iid)

    out = _run_shell(ssm, iid, ["ss -Htln sport = :22", "systemctl is-active sshd"])
    assert "LISTEN" in out, (
        f"sshd must be LISTENing on port 22 inside the instance; `ss -Htln sport = :22` returned "
        f"{out!r}"
    )
    assert "0.0.0.0:22" in out, (
        f"the listener must be bound to every local address, so the host is not what restricts the "
        f"source; stdout was {out!r}"
    )
    assert out.strip().splitlines()[-1] == "active", (
        f"systemctl must report sshd 'active'; the last stdout line was "
        f"{out.strip().splitlines()[-1]!r}"
    )

    # The other half of the composition, taken server-side over exactly the instance's own groups.
    attached = sorted(g["GroupId"] for g in _instance(ec2, iid)["SecurityGroups"])
    assert attached == sorted(sgs.values()), (
        f"the instance must carry exactly the two groups the launch named; got {attached!r}"
    )
    open_to_world = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
            GroupIds=attached,
            Filters=[{"Name": "ip-permission.cidr", "Values": ["0.0.0.0/0"]},
                     {"Name": "ip-permission.from-port", "Values": ["22"]}]):
        open_to_world.extend(g["GroupId"] for g in page["SecurityGroups"])
    assert open_to_world == [], (
        f"no group attached to this instance may allow 22 from 0.0.0.0/0 — that absence, held "
        f"against a listener that IS up, is the whole diagnosis; the filter matched "
        f"{open_to_world!r}"
    )
    # ...and the barrier proving the filter works at all: the VPC-scoped rule IS found by its cidr.
    vpc_scoped = []
    for page in ec2.get_paginator("describe_security_groups").paginate(
            GroupIds=attached,
            Filters=[{"Name": "ip-permission.cidr", "Values": [vpc_cidr]},
                     {"Name": "ip-permission.from-port", "Values": ["22"]}]):
        vpc_scoped.extend(g["GroupId"] for g in page["SecurityGroups"])
    assert vpc_scoped == [sgs["vpcssh"]], (
        f"the same filter shape must find the VPC-scoped rule, otherwise the empty result above "
        f"proves nothing; got {vpc_scoped!r}"
    )


def _usable_subnet(ctx, ec2, instance_type: str) -> tuple[str, str, str]:
    """The shared network's VPC id, CIDR and a public subnet in an AZ that offers ``instance_type``."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    net = ctx.network()
    usable = sorted(az for az in net.availability_zones if az in offered)
    assert usable, (
        f"no AZ in the shared network offers {instance_type!r}; network AZs were "
        f"{net.availability_zones!r}, offerings were {sorted(offered)!r}"
    )
    return net.vpc_id, net.cidr, net.subnets[usable[0]]


def _al2023_ami(ctx) -> str:
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM parameter should hold an AMI id, got {ami!r}"
    return ami


def _ssm_role(ctx, iam) -> str:
    arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
    name = ctx.unique_name("sim2real-scn-ec2ssm-")
    import json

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
    """Terminate and WAIT: a group cannot be deleted while an ENI holds it, and on_cleanup is LIFO."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(InstanceIds=ids)


def _instance(ec2, iid: str) -> dict:
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=[iid]):
        found.extend(i for r in page["Reservations"] for i in r["Instances"])
    assert len(found) == 1, f"describe_instances returned {len(found)} rows for {iid!r}"
    return found[0]


def _wait_online(ssm, iid: str) -> None:
    """Poll the SSM inventory for the agent's PingStatus. An observable condition, never a sleep."""
    deadline = time.monotonic() + _SSM_ONLINE_DEADLINE_S
    last: list = []
    while time.monotonic() < deadline:
        last = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [iid]}])["InstanceInformationList"]
        if last and last[0]["PingStatus"] == "Online":
            assert last[0]["ResourceType"] == "EC2Instance", (
                f"a managed EC2 instance registers with ResourceType EC2Instance; got {last[0]!r}"
            )
            return
        time.sleep(10)
    raise AssertionError(
        f"instance {iid!r} never reached PingStatus Online within {_SSM_ONLINE_DEADLINE_S}s. "
        f"An instance provisioned but unreachable over its own control channel is a FAILURE, not an "
        f"environment limit. Last inventory: {last!r}"
    )


def _run_shell(ssm, iid: str, commands: list[str]) -> str:
    """SendCommand + poll to a terminal invocation state; returns stdout."""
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
        f"the command must reach the terminal state Success; got {inv and inv['Status']!r} with "
        f"stderr {inv and inv.get('StandardErrorContent')!r}"
    )
    return inv["StandardOutputContent"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
