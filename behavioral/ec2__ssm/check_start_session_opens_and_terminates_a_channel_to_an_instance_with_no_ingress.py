"""start-session-opens-and-terminates-a-channel-to-an-instance-with-no-ingress."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "start-session-opens-and-terminates-a-channel-to-an-instance-with-no-ingress"
GROUP = "environment-fidelity"
SERVICES = ["ec2", "ssm"]

_SSM_ONLINE_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartSession opens a websocket data channel to an instance whose only security group carries
    zero ingress rules; the session appears in the Active listing keyed to the target instance, and
    TerminateSession moves it out of Active and into History with an EndDate.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    az = _usable_az(ec2, "t3.micro", net.availability_zones)
    subnet = net.subnets[az]

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-noingress-"),
        Description="sim2real reference-architectures instance group with no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_security_group(GroupId=sg))

    # The precondition that makes the claim mean anything: nothing may reach in.
    perms = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
    assert perms == [], (
        f"the instance's only group must carry zero ingress rules; got {perms!r}"
    )

    profile = _ssm_role(ctx, ctx.client("iam"))
    iid = _launch(ctx, ec2, subnet, [sg], profile)
    _wait_online(ssm, iid)

    started = ssm.start_session(Target=iid)
    sid = started["SessionId"]
    ctx.on_cleanup(lambda: _terminate_session(ctx, sid))
    assert started["StreamUrl"].startswith("wss://"), (
        f"the data channel is a websocket URL; StartSession returned "
        f"{started['StreamUrl'].split('?')[0]!r}"
    )
    assert started["TokenValue"], (
        f"StartSession must return a non-empty TokenValue; got {started['TokenValue']!r}"
    )
    assert sid and "-" in sid, (
        f"StartSession mints a non-empty SessionId keyed on the CALLER rather than on the target — "
        f"measured as <caller-identity>-<random>, so nothing about the instance id may be inferred "
        f"from it; got {sid!r}"
    )

    active = _sessions(ssm, "Active")
    assert sid in active, (
        f"the session just started must be listed Active; DescribeSessions(Active) returned "
        f"{sorted(active)!r}"
    )
    assert active[sid]["Target"] == iid, (
        f"the Active listing must name the target instance; got {active[sid]!r}"
    )

    ssm.terminate_session(SessionId=sid)
    still = _poll(lambda: sid in _sessions(ssm, "Active"), lambda present: not present,
                  description=f"session {sid} left the Active listing")
    assert still is False, f"session {sid!r} is still Active after TerminateSession"
    history = _poll(lambda: _sessions(ssm, "History"), lambda h: sid in h,
                    description=f"session {sid} appeared in the History listing")
    assert history[sid]["Target"] == iid, (
        f"the History entry must name the same target; got {history[sid]!r}"
    )
    assert history[sid].get("EndDate") is not None, (
        f"a terminated session carries an EndDate; got {history[sid]!r}"
    )


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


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


def _launch(ctx, ec2, subnet: str, groups: list[str], profile: str) -> str:
    from botocore.exceptions import ClientError

    kwargs = dict(ImageId=_al2023_ami(ctx), InstanceType="t3.micro", MinCount=1, MaxCount=1,
                  SubnetId=subnet, SecurityGroupIds=groups,
                  IamInstanceProfile={"Name": profile},
                  MetadataOptions={"HttpTokens": "required"},
                  TagSpecifications=[{"ResourceType": "instance",
                                      "Tags": [{"Key": "sim2real",
                                                "Value": "reference-architectures"}]}])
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


def _terminate_session(ctx, sid: str) -> None:
    """Idempotent: a session already terminated by the graded path is not a leak."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("ssm").terminate_session(SessionId=sid)
    except ClientError as exc:
        # ValidationException("Session is not in a valid state") is what an ALREADY-terminated
        # session returns, which is the happy path here: the graded call closed it first.
        if exc.response["Error"]["Code"] in ("ValidationException", "InvalidDocument",
                                             "TargetNotConnected", "DoesNotExistException"):
            return
        raise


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
        f"instance {iid!r} never reached PingStatus Online within {_SSM_ONLINE_DEADLINE_S}s — "
        f"provisioned but unconnectable is a FAILURE, not an environment limit. Last inventory: "
        f"{last!r}"
    )


def _sessions(ssm, state: str) -> dict[str, dict]:
    """Every session in *state*, keyed by SessionId."""
    out: dict[str, dict] = {}
    for page in ssm.get_paginator("describe_sessions").paginate(State=state):
        for s in page["Sessions"]:
            out[s["SessionId"]] = s
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
