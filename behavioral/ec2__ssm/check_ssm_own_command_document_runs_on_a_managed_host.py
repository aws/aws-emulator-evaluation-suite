"""ssm-own-command-document-runs-on-a-managed-host."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-own-command-document-runs-on-a-managed-host"
GROUP = "run-command"
SERVICES = ['ec2', 'ssm']

_AL2023_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_POLICIES = ('arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore',)
_INSTANCE_TYPE = "t3.micro"
_TERMINAL = ("Success", "Cancelled", "TimedOut", "Failed")
_THROTTLE = ("Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyUpdates")


def _call_with_retry(fn, codes=_THROTTLE, retries=30, delay=2.0):
    last = None
    for _ in range(retries):
        try:
            return fn()
        except ClientError as exc:
            last = exc
            if exc.response.get("Error", {}).get("Code") in codes:
                time.sleep(delay)
                continue
            raise
    raise last


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(probe, predicate, timeout_s, interval_s=5.0, what=""):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what or 'condition'} not met within {timeout_s}s (last observed: {last!r})"
            )
        time.sleep(min(interval_s, max(0.0, deadline - time.monotonic())))


def _usable_zone(ec2, within):
    """An AZ of `within` that is available and offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    }
    usable = sorted(offered & available & set(within))
    assert usable, f"no available AZ offers {_INSTANCE_TYPE}: {sorted(offered)!r} {sorted(available)!r}"
    return usable[0]


def _terminate_and_wait(ec2, instance_id, timeout_s=300):
    """Terminate and wait until terminated, so the instance profile can be deleted."""
    try:
        _call_with_retry(lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        states = [
            i["State"]["Name"]
            for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]
        ]
        if all(s == "terminated" for s in states):
            return
        time.sleep(5)
    raise AssertionError(f"instance {instance_id} not terminated within {timeout_s}s")


def _drop_instance_profile(iam, profile_name, role_name):
    for attempt in range(12):
        try:
            iam.remove_role_from_instance_profile(InstanceProfileName=profile_name, RoleName=role_name)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                break
            if attempt == 11:
                raise
            time.sleep(5)
    for attempt in range(12):
        try:
            iam.delete_instance_profile(InstanceProfileName=profile_name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            if attempt == 11:
                raise
            time.sleep(5)


def _drop_role(iam, role_name):
    for arn in _POLICIES:
        try:
            iam.detach_role_policy(RoleName=role_name, PolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    for attempt in range(12):
        try:
            iam.delete_role(RoleName=role_name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            if attempt == 11:
                raise
            time.sleep(5)


def _managed_host(ctx, ssm, ec2, iam, tag_value):
    """Launch one AL2023 host under an SSM instance profile and wait until its agent is Online.

    The host is tagged ``sim2real=<tag_value>``; every create registers its own cleanup."""
    role_name = ctx.unique_name("sim2real-behav-host-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))
    ctx.on_cleanup(lambda: _drop_role(iam, role_name))
    for arn in _POLICIES:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=arn)
    iam.create_instance_profile(InstanceProfileName=role_name)
    ctx.on_cleanup(lambda: _drop_instance_profile(iam, role_name, role_name))
    iam.add_role_to_instance_profile(InstanceProfileName=role_name, RoleName=role_name)

    shared = ctx.network()
    zone = _usable_zone(ec2, shared.availability_zones)
    ami = ssm.get_parameter(Name=_AL2023_AMI_PARAM)["Parameter"]["Value"]
    tag_spec = [{"ResourceType": rt, "Tags": [{"Key": "Name", "Value": role_name},
                                              {"Key": "sim2real", "Value": tag_value}]}
                for rt in ("instance", "volume")]
    # A brand-new instance profile is not immediately resolvable by RunInstances.
    reservation = _call_with_retry(
        lambda: ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            SubnetId=shared.subnets[zone], IamInstanceProfile={"Name": role_name},
            TagSpecifications=tag_spec,
        ),
        codes=_THROTTLE + ("InvalidParameterValue",), retries=30, delay=5.0,
    )
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ec2, instance_id))

    def _agent_view():
        for page in ssm.get_paginator("describe_instance_information").paginate():
            for info in page["InstanceInformationList"]:
                if info.get("InstanceId") == instance_id:
                    return info
        return None

    _poll(_agent_view, lambda i: i is not None and i.get("PingStatus") == "Online",
          timeout_s=_budget_s(ctx, 300), what=f"the SSM agent on {instance_id} coming Online")
    return instance_id


def _invocation(ssm, command_id, instance_id):
    try:
        return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
            return None
        raise


def _finished(ssm, command_id, instance_id, timeout_s=180):
    return _poll(
        lambda: _invocation(ssm, command_id, instance_id),
        lambda i: i is not None and i.get("Status") in _TERMINAL,
        timeout_s=timeout_s, what=f"invocation {command_id} on {instance_id} reaching a terminal status",
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Command document the account created runs on a managed host like an AWS-owned one does:
    the invocation reaches Success and returns the step's stdout.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-creating-content.html
    """
    ssm = ctx.client("ssm")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    doc = ctx.unique_name("sim2real-behav-owndoc-")
    marker = ctx.unique_name("own-doc-")
    content = {"schemaVersion": "2.2", "description": "own command document",
               "mainSteps": [{"action": "aws:runShellScript", "name": "run",
                              "inputs": {"runCommand": [f"echo {marker}"]}}]}
    ssm.create_document(Name=doc, DocumentType="Command", Content=json.dumps(content))
    ctx.on_cleanup(lambda: ssm.delete_document(Name=doc))
    _poll(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
          lambda s: s == "Active", timeout_s=_budget_s(ctx, 60), what=f"document {doc} becoming Active")
    instance_id = _managed_host(ctx, ssm, ec2, iam, ctx.unique_name("sim2real-behav-owndoc-"))

    control = _call_with_retry(lambda: ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": ["echo control"]}, TimeoutSeconds=120))
    ctl = _finished(ssm, control["Command"]["CommandId"], instance_id, timeout_s=_budget_s(ctx, 180))
    assert ctl["Status"] == "Success", f"the AWS-owned control ended {ctl['Status']!r}"

    sent = _call_with_retry(lambda: ssm.send_command(InstanceIds=[instance_id], DocumentName=doc,
                                                     TimeoutSeconds=120))
    inv = _finished(ssm, sent["Command"]["CommandId"], instance_id, timeout_s=_budget_s(ctx, 180))
    assert inv["Status"] == "Success", f"the own-document invocation ended {inv['Status']!r}: {inv!r}"
    assert inv["StandardOutputContent"].strip() == marker, f"stdout was {inv['StandardOutputContent']!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
