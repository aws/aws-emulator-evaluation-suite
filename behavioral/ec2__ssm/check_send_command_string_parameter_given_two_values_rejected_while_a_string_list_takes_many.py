"""send-command-string-parameter-given-two-values-rejected-while-a-string-list-takes-many."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-string-parameter-given-two-values-rejected-while-a-string-list-takes-many"
GROUP = "run-command"
SERVICES = ["ec2", "ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TYPE = "t3.micro"
_DONE = ("Success", "Failed", "Cancelled", "TimedOut")
_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")
_DOC = {
    "schemaVersion": "2.2",
    "description": "Prints one label, then runs each entry of a list as its own command.",
    "parameters": {
        "label": {"type": "String", "description": "One word printed first."},
        "steps": {"type": "StringList", "description": "Commands run in order."},
    },
    "mainSteps": [
        {"action": "aws:runShellScript", "name": "label",
         "inputs": {"runCommand": ["echo label={{label}}"]}},
        {"action": "aws:runShellScript", "name": "steps",
         "inputs": {"runCommand": "{{steps}}"}},
    ],
}


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _left(ctx, cap):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 120.0))


def _wait_for(read, done, budget_s, what):
    """Read until ``done`` holds on the answer; raise naming the last answer when time is up."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _zone_subnet(ec2, net):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = sorted(z for z in net.subnets if z in offered and z in up)
    assert zones, f"no zone of the network offers {_TYPE}: offered {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _drop_instance(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 240
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = res[0]["Instances"][0]["State"]["Name"] if res else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after its terminate")
        time.sleep(2)


def _drop_profile(iam, profile, role):
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")()


def _drop_role(iam, role):
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _managed_node(ctx):
    """Launch a tagged instance with a Systems Manager profile and wait until its agent is Online."""
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-rc-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    profile = iam.create_instance_profile(InstanceProfileName=name, Tags=tag)["InstanceProfile"]
    ctx.on_cleanup(lambda p=name: _drop_profile(iam, p, p))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)

    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real run command node, no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    subnet = _zone_subnet(ec2, net)
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]

    launched = None
    for attempt in range(8):
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[sg],
                IamInstanceProfile={"Arn": profile["Arn"]},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                                   {"ResourceType": "volume", "Tags": tag}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is refused by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda i=launched: _drop_instance(ec2, i))
    assert _INSTANCE_ID.fullmatch(launched), f"RunInstances returned instance id {launched!r}"

    _wait_for(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [launched]}]
        )["InstanceInformationList"],
        lambda rows: bool(rows) and rows[0].get("PingStatus") == "Online",
        _left(ctx, 600), "the instance registering with Systems Manager",
    )
    return launched


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """SendCommand refuses a String document parameter given two values with InvalidParameters and
    sends nothing, while the same send with one value runs and its StringList takes several.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-syntax-data-elements-parameters.html
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-xsvc-rcdoc-")
    ssm.create_document(Name=doc, Content=json.dumps(_DOC), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda d=doc: ssm.delete_document(Name=d), "InvalidDocument"))
    _wait_for(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
              lambda s: s == "Active", _left(ctx, 60), "the document becoming Active")
    node = _managed_node(ctx)

    word, other = f"w{uuid.uuid4().hex[:10]}", f"x{uuid.uuid4().hex[:10]}"
    marks = [f"m{uuid.uuid4().hex[:10]}" for _ in range(2)]
    steps = [f"echo {m}" for m in marks]

    refused = _error(lambda: ssm.send_command(
        InstanceIds=[node], DocumentName=doc, TimeoutSeconds=600,
        Parameters={"label": [word, other], "steps": steps},
    ))
    assert refused == (
        "InvalidParameters", "Parameters provided in document are invalid or not supported."), (
        f"a String parameter given two values was answered {refused!r}"
    )
    sent = {"label": [word], "steps": steps}
    command = ssm.send_command(
        InstanceIds=[node], DocumentName=doc, TimeoutSeconds=600, Parameters=sent,
    )["Command"]
    command_id = command["CommandId"]
    assert _COMMAND_ID.fullmatch(command_id), f"SendCommand returned CommandId {command_id!r}"
    assert command["Parameters"] == sent, (
        f"SendCommand returned Parameters {command['Parameters']!r}, expected {sent!r}"
    )

    def _on_node():
        listed = ssm.list_commands(InstanceId=node)["Commands"]
        return [c["CommandId"] for c in listed if c["DocumentName"] == doc]

    # The accepted send listing on the node shows the listing is current for this document.
    by_doc = _wait_for(_on_node, lambda ids: command_id in ids, _left(ctx, 60),
                       "ListCommands listing the accepted command on the node")
    assert by_doc == [command_id], (
        f"the node lists {len(by_doc)} command(s) of the document, expected only the accepted one"
    )

    def _plugin(step):
        def read():
            try:
                return ssm.get_command_invocation(
                    CommandId=command_id, InstanceId=node, PluginName=step)
            except ClientError as exc:
                # The invocation is not readable until the command has reached the node.
                if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                    return {"Status": None}
                raise
        return _wait_for(read, lambda r: r["Status"] in _DONE, _left(ctx, 300),
                         f"step {step!r} reaching a final status")

    wants = {"label": f"label={word}\n", "steps": f"{marks[0]}\n{marks[1]}\n"}
    for step, want in wants.items():
        inv = _plugin(step)
        assert inv["Status"] == "Success", (
            f"step {step!r} ended {inv['Status']!r}: {inv.get('StandardErrorContent', '')[-200:]!r}"
        )
        assert inv["StandardOutputContent"] == want, (
            f"step {step!r} printed {inv['StandardOutputContent']!r}, expected {want!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
