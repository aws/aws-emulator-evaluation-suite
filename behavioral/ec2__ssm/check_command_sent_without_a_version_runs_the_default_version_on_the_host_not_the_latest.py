"""command-sent-without-a-version-runs-the-default-version-on-the-host-not-the-latest."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "command-sent-without-a-version-runs-the-default-version-on-the-host-not-the-latest"
GROUP = "run-command"
SERVICES = ["ec2", "ssm"]

_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_HOST_TYPE = "t3.micro"
_DONE = {"Success", "Failed", "Cancelled", "TimedOut", "Undeliverable", "Terminated"}
_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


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


def _deadline(ctx, cap_s: float) -> float:
    """A monotonic deadline cap_s away, kept inside what the runner has left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _wait_for(read, done, deadline: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last value once the deadline passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the host and wait until EC2 reports it terminated, so its profile can go."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    stop_at = time.monotonic() + 300
    while time.monotonic() < stop_at:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        states = {i["State"]["Name"] for r in found for i in r["Instances"]}
        if states <= {"terminated"}:
            return
        time.sleep(2)
    raise AssertionError(f"host {instance_id} was still not terminated after 300 s")


def _zone_for_host(ec2, zones):
    """The first shared-network zone that is available and offers the host type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_HOST_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    fit = [z for z in zones if z in offered and z in up]
    assert fit, f"no shared-network zone offers {_HOST_TYPE}: zones {list(zones)!r}"
    return fit[0]


def _managed_host(ctx, ec2, iam, ssm, host_tags):
    """One Amazon Linux 2023 host under its own SSM instance profile, Online in Systems Manager."""
    name = ctx.unique_name("sim2real-xsvc-host-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": name}])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))

    net = ctx.network()
    zone = _zone_for_host(ec2, net.availability_zones)
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    labels = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}] + host_tags
    spec = [{"ResourceType": kind, "Tags": labels} for kind in ("instance", "volume")]
    launched = None
    for attempt in range(10):
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_HOST_TYPE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[zone], IamInstanceProfile={"Name": name},
                MetadataOptions={"HttpTokens": "required"}, TagSpecifications=spec,
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new instance profile reaches EC2 a few seconds after IAM creates it.
            if err["Code"] != "InvalidParameterValue" or "instance profile" not in err["Message"].lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))
    assert _INSTANCE_ID.fullmatch(instance_id), f"RunInstances returned id of shape {instance_id!r}"

    def _ping():
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        return found[0]["PingStatus"] if found else None

    _wait_for(_ping, lambda s: s == "Online", _deadline(ctx, 480),
              "the host's agent registering Online")
    return instance_id


def _script_document(lines):
    """A Command document whose one step prints each line."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints a fixed marker.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "print",
                       "inputs": {"runCommand": [f"echo {line}" for line in lines]}}],
    })


def _run_and_read(ctx, ssm, host, **request):
    """Send one command to the host, wait for its invocation to finish, return (command, output)."""
    command = ssm.send_command(InstanceIds=[host], TimeoutSeconds=600, **request)["Command"]
    assert _COMMAND_ID.fullmatch(command["CommandId"]), f"CommandId has shape {command['CommandId']!r}"

    def _read():
        try:
            return ssm.get_command_invocation(CommandId=command["CommandId"], InstanceId=host)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return None
            raise

    done = _wait_for(_read, lambda inv: inv is not None and inv["Status"] in _DONE,
                     _deadline(ctx, 300), "the command finishing on the host")
    assert done["Status"] == "Success", f"the invocation ended {done['Status']!r}"
    return command, done["StandardOutputContent"].strip()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """A command sent with no DocumentVersion records $DEFAULT and the host runs the default
    version's script, not the newer latest one; moving the default moves what that send runs.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_SendCommand.html
    """
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    doc = ctx.unique_name("sim2real-xsvc-doc-")
    first, second = f"first-{doc}", f"second-{doc}"

    created = ssm.create_document(Name=doc, DocumentType="Command", DocumentFormat="JSON",
                                  Content=_script_document([first]),
                                  Tags=[{"Key": "sim2real", "Value": doc}])["DocumentDescription"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    assert created["DocumentVersion"] == "1", f"a new document has version {created['DocumentVersion']!r}"
    updated = ssm.update_document(Name=doc, DocumentVersion="$LATEST", DocumentFormat="JSON",
                                  Content=_script_document([second]))["DocumentDescription"]
    assert (updated["DocumentVersion"], updated["DefaultVersion"]) == ("2", "1"), (
        f"after an update the version/default were {updated['DocumentVersion']!r}/"
        f"{updated['DefaultVersion']!r}, expected '2'/'1'")

    host = _managed_host(ctx, ec2, iam, ssm, [])

    unpinned, printed = _run_and_read(ctx, ssm, host, DocumentName=doc)
    assert unpinned["DocumentVersion"] == "$DEFAULT", (
        f"a send with no version recorded DocumentVersion {unpinned['DocumentVersion']!r}")
    assert printed == first, f"the host ran {printed!r}, expected the default version's {first!r}"

    latest, printed = _run_and_read(ctx, ssm, host, DocumentName=doc, DocumentVersion="$LATEST")
    assert latest["DocumentVersion"] == "$LATEST", (
        f"a $LATEST send recorded DocumentVersion {latest['DocumentVersion']!r}")
    assert printed == second, f"the host ran {printed!r} for $LATEST, expected {second!r}"

    moved = ssm.update_document_default_version(Name=doc, DocumentVersion="2")["Description"]
    assert moved["DefaultVersion"] == "2", f"the default became {moved['DefaultVersion']!r}"
    after, printed = _run_and_read(ctx, ssm, host, DocumentName=doc)
    assert after["DocumentVersion"] == "$DEFAULT", (
        f"a send with no version recorded DocumentVersion {after['DocumentVersion']!r} after the move")
    assert printed == second, f"after the default moved to 2 the host ran {printed!r}, expected {second!r}"

    listed = ssm.list_commands(CommandId=unpinned["CommandId"])["Commands"]
    assert [c["DocumentVersion"] for c in listed] == ["$DEFAULT"], (
        f"ListCommands shows the first send's version as {[c['DocumentVersion'] for c in listed]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
