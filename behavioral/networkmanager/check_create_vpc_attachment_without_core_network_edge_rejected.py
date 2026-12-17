"""create-vpc-attachment-without-core-network-edge-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vpc-attachment-without-core-network-edge-rejected"
GROUP = "core-network-attachments"
SERVICES = ["networkmanager", "ec2"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# Core and global network creates and deletes settle within a few minutes.
_WAIT_S = 420.0
#: Attachment states a delete is refused in.
_ATTACHMENT_BUSY = ("CREATING", "UPDATING", "PENDING_NETWORK_UPDATE")


def _refusal(fn):
    """(code, message) of the refused call; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, but a refusal was expected: {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, floor_s=30.0, every_s=2.0):
    """Poll ``read()`` until ``done(value)``, within the time the runner leaves; raise otherwise."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 20.0) if left is not None else 240.0)
    stop = time.monotonic() + budget
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(every_s)


def _core_network_state(nm, cn_id):
    try:
        return nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _global_network_gone(nm, gn_id):
    found = nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"]
    return not found or found[0]["State"] == "DELETED"


def _drop_core_network(ctx, nm, cn_id):
    _wait_for(ctx, lambda: _core_network_state(nm, cn_id), lambda s: s in ("AVAILABLE", "GONE"),
              "core network settling before its delete", floor_s=_WAIT_S)
    _teardown(lambda: nm.delete_core_network(CoreNetworkId=cn_id), "ResourceNotFoundException")()
    _wait_for(ctx, lambda: _core_network_state(nm, cn_id), lambda s: s == "GONE",
              "core network deletion", floor_s=_WAIT_S)


def _drop_global_network(ctx, nm, gn_id):
    _teardown(lambda: nm.delete_global_network(GlobalNetworkId=gn_id), "ResourceNotFoundException")()
    _wait_for(ctx, lambda: _global_network_gone(nm, gn_id), bool, "global network deletion",
              floor_s=_WAIT_S)


def _attachment_state(nm, attachment_id):
    try:
        answer = nm.get_vpc_attachment(AttachmentId=attachment_id)
        return answer["VpcAttachment"]["Attachment"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_attachment(ctx, nm, attachment_id):
    # A delete is refused while the attachment is still being created or updated.
    _wait_for(ctx, lambda: _attachment_state(nm, attachment_id),
              lambda s: s not in _ATTACHMENT_BUSY, "attachment settling before its delete",
              floor_s=_WAIT_S)
    _teardown(lambda: nm.delete_attachment(AttachmentId=attachment_id),
              "ResourceNotFoundException")()
    _wait_for(ctx, lambda: _attachment_state(nm, attachment_id), lambda s: s == "GONE",
              "attachment deletion", floor_s=_WAIT_S)


def _policy(region):
    return json.dumps({
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64600-64700"],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": "apps", "require-attachment-acceptance": False}],
        "attachment-policies": [{
            "rule-number": 10,
            "condition-logic": "or",
            "conditions": [{"type": "any"}],
            "action": {"association-method": "constant", "segment": "apps"},
        }],
    })


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A core network whose submitted policy was never executed has no live policy and no edge, so
    CreateVpcAttachment is refused, and the refusal leaves that change set ready to execute.
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    sts = ctx.client("sts")
    caller = sts.get_caller_identity()["Arn"]
    assert re.fullmatch(r"arn:aws[a-z-]*:(iam|sts)::\d{12}:.+", caller), f"caller ARN shape {caller!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id shape {vpc_id!r}"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in the Region"
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.0.0/28", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]
    subnet_id = subnet["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    subnet_arn = subnet["SubnetArn"]
    arn_head = re.fullmatch(r"(arn:aws[a-z-]*:ec2:[a-z0-9-]+:\d{12}:)subnet/(subnet-[0-9a-f]{8,17})", subnet_arn)
    assert arn_head and arn_head.group(2) == subnet_id, f"subnet ARN shape {subnet_arn!r}"
    vpc_arn = f"{arn_head.group(1)}vpc/{vpc_id}"

    gn_id = nm.create_global_network(
        Description=ctx.unique_name("sim2real-gn-"), Tags=[_TAG],
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(lambda: _drop_global_network(ctx, nm, gn_id))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id shape {gn_id!r}"
    _wait_for(ctx, lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
              lambda s: s == "AVAILABLE", "global network AVAILABLE")

    # Created with no policy: a policy passed to CreateCoreNetwork is executed at once.
    cn_id = nm.create_core_network(
        GlobalNetworkId=gn_id, Description=ctx.unique_name("sim2real-cn-"),
        ClientToken=str(uuid.uuid4()), Tags=[_TAG],
    )["CoreNetwork"]["CoreNetworkId"]
    ctx.on_cleanup(lambda: _drop_core_network(ctx, nm, cn_id))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), f"core network id shape {cn_id!r}"
    state = _wait_for(ctx, lambda: _core_network_state(nm, cn_id), lambda s: s != "CREATING",
                      "core network leaving CREATING", floor_s=_WAIT_S)
    assert state == "AVAILABLE", f"core network state {state!r}, expected 'AVAILABLE'"

    put = nm.put_core_network_policy(
        CoreNetworkId=cn_id, PolicyDocument=_policy(ctx.region), ClientToken=str(uuid.uuid4()),
    )["CoreNetworkPolicy"]
    assert put["PolicyVersionId"] == 1, f"first policy version id {put['PolicyVersionId']!r}"

    # Positive control: the submitted policy is accepted and its change set waits to be executed.
    latest = _wait_for(
        ctx, lambda: nm.get_core_network_policy(CoreNetworkId=cn_id, Alias="LATEST")["CoreNetworkPolicy"],
        lambda p: p.get("ChangeSetState") not in ("PENDING_GENERATION", None), "change set generated")
    assert latest["ChangeSetState"] == "READY_TO_EXECUTE", f"change set state {latest['ChangeSetState']!r}"
    changes = nm.get_core_network_change_set(
        CoreNetworkId=cn_id, PolicyVersionId=latest["PolicyVersionId"])["CoreNetworkChanges"]
    edge_adds = [c for c in changes if c.get("Type") == "CORE_NETWORK_EDGE" and c.get("Action") == "ADD"]
    assert [c.get("NewValues", {}).get("EdgeLocations") for c in edge_adds] == [[ctx.region]], (
        f"expected one pending edge ADD for {ctx.region!r}; change set was {changes!r}")
    core = nm.get_core_network(CoreNetworkId=cn_id)["CoreNetwork"]
    assert not core.get("Edges"), f"no edge is deployed before execution, got {core.get('Edges')!r}"

    def attach():
        answer = nm.create_vpc_attachment(
            CoreNetworkId=cn_id, VpcArn=vpc_arn, SubnetArns=[subnet_arn],
            ClientToken=str(uuid.uuid4()), Tags=[_TAG],
        )
        ctx.on_cleanup(lambda a=answer["VpcAttachment"]["Attachment"]["AttachmentId"]: _drop_attachment(ctx, nm, a))
        return answer

    code, message = _refusal(attach)
    assert (code, message) == ("ValidationException", "A live policy was not found"), (
        f"CreateVpcAttachment refusal was {(code, message)!r}")

    # The refusal neither executes nor discards the pending change set.
    after = nm.get_core_network_policy(CoreNetworkId=cn_id, Alias="LATEST")["CoreNetworkPolicy"]
    assert (after["PolicyVersionId"], after["ChangeSetState"]) == (latest["PolicyVersionId"], "READY_TO_EXECUTE"), (
        f"after the refusal LATEST was version {after['PolicyVersionId']!r} in {after['ChangeSetState']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
