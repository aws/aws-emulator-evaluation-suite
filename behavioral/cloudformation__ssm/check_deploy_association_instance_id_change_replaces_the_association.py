"""deploy-association-instance-id-change-replaces-the-association."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-association-instance-id-change-replaces-the-association"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

_ASSOC_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{17}$")
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.nano"
_FINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
          "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
          "UPDATE_ROLLBACK_FAILED"}


def _seconds(ctx, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, left - 90.0) if left else cap


def _until(read, done, what: str, ctx, cap: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + _seconds(ctx, cap)
    value = None
    while time.monotonic() < deadline:
        value = read()
        if done(value):
            return value
        time.sleep(2)
    raise AssertionError(f"{what} never happened; last read {value!r}")


def _stack_end(cfn, stack_id: str, ctx) -> str:
    """The stack's terminal status; REVIEW_IN_PROGRESS keeps the poll going."""
    return _until(lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                  lambda s: s in _FINAL, "a terminal stack status", ctx)


def _drop_stack(cfn, stack_id: str, ctx) -> None:
    cfn.delete_stack(StackName=stack_id)
    end = _stack_end(cfn, stack_id, ctx)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end!r}")


def _states(ec2, ids: list[str]) -> set[str]:
    """The instances' state names; empty while EC2 does not list them yet after the launch."""
    try:
        pages = ec2.describe_instances(InstanceIds=ids)["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return set()
        raise
    return {i["State"]["Name"] for r in pages for i in r["Instances"]}


def _terminate(ec2, ids: list[str], ctx) -> None:
    ec2.terminate_instances(InstanceIds=ids)
    _until(lambda: _states(ec2, ids), lambda states: states == {"terminated"},
           "instance termination", ctx, cap=420.0)


def _drop_group(ec2, group_id: str) -> None:
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refused call; a success raises with what it returned."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal; the call returned {got!r}")


def _template(doc_name: str) -> str:
    # An association made with InstanceId takes only a schema 1.2 Command document.
    content = {
        "schemaVersion": "1.2",
        "description": "Prints the note it is given.",
        "parameters": {"note": {"type": "String", "default": "none"}},
        "runtimeConfig": {"aws:runShellScript": {"properties": [
            {"id": "0.aws:runShellScript", "runCommand": ["echo {{ note }}"]}]}},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Node": {"Type": "String"}, "Note": {"Type": "String"}},
        "Resources": {
            "Doc": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": doc_name, "DocumentType": "Command", "Content": content,
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Assoc": {"Type": "AWS::SSM::Association", "Properties": {
                "Name": {"Ref": "Doc"}, "InstanceId": {"Ref": "Node"},
                "Parameters": {"note": [{"Ref": "Note"}]},
            }},
        },
        "Outputs": {"AssocId": {"Value": {"Fn::GetAtt": ["Assoc", "AssociationId"]}}},
    })


def _params(node: str, note: str) -> list[dict]:
    return [{"ParameterKey": "Node", "ParameterValue": node},
            {"ParameterKey": "Note", "ParameterValue": note}]


def _plan(cfn, stack_id: str, name: str, body: str, params: list[dict], ctx) -> dict:
    """Create change set ``name`` and return the one change it plans for Assoc."""
    cfn.create_change_set(StackName=stack_id, ChangeSetName=name, TemplateBody=body,
                          Parameters=params)
    cs = _until(lambda: cfn.describe_change_set(StackName=stack_id, ChangeSetName=name),
                lambda c: c["Status"] == "FAILED" or (
                    c["Status"] == "CREATE_COMPLETE" and c.get("ExecutionStatus") == "AVAILABLE"),
                f"change set {name} becoming executable", ctx, cap=180.0)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {name!r} failed: {cs.get('StatusReason')!r}"
    planned = [c["ResourceChange"] for c in cs["Changes"]
               if c["ResourceChange"]["LogicalResourceId"] == "Assoc"]
    assert len(planned) == 1, f"change set {name!r} must plan one Assoc change; got {planned!r}"
    return planned[0]


def _assoc_id(cfn, stack_id: str) -> str:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outs}.get("AssocId", "")


def _on_instance(ssm, instance_id: str, doc_name: str) -> list[str]:
    pages = ssm.get_paginator("list_associations").paginate(
        AssociationFilterList=[{"key": "InstanceId", "value": instance_id},
                               {"key": "Name", "value": doc_name}])
    return sorted(a["AssociationId"] for p in pages for a in p["Associations"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """InstanceId of AWS::SSM::Association is create-only: a Parameters change is planned in place,
    while pointing InstanceId at another instance plans and performs a replacement, leaving State
    Manager with a new association on the new instance and none on the old one.
    """
    cfn = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-assocrep-sg-"), Description="sim2real no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _drop_group(ec2, gid))

    tagset = [{"Key": "sim2real", "Value": CHECK},
              {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-assocrep-node-")}]
    reservation = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=2, MaxCount=2,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": net.subnets[zones[0]],
                            "AssociatePublicIpAddress": False, "Groups": [group_id]}],
        MetadataOptions={"HttpTokens": "required"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": tagset},
                           {"ResourceType": "volume", "Tags": tagset}])
    nodes = sorted(i["InstanceId"] for i in reservation["Instances"])
    ctx.on_cleanup(lambda ids=tuple(nodes): _terminate(ec2, list(ids), ctx))
    assert len(nodes) == 2 and all(_INSTANCE_ID.match(n) for n in nodes), (
        f"RunInstances must return two i- ids; got {len(nodes)}")
    _until(lambda: _states(ec2, nodes), lambda states: states == {"running"},
           "both instances running", ctx)

    doc_name = ctx.unique_name("sim2real-xsvc-assocrep-doc-")
    body = _template(doc_name)
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-assocrep-stk-"), TemplateBody=body,
        Parameters=_params(nodes[0], "one"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid, ctx))
    end = _stack_end(cfn, stack_id, ctx)
    assert end == "CREATE_COMPLETE", f"the stack must deploy; it ended {end!r}"

    first = _assoc_id(cfn, stack_id)
    assert _ASSOC_ID.match(first), f"AssociationId must be a lowercase UUID; got {first!r}"
    desc = ssm.describe_association(AssociationId=first)["AssociationDescription"]
    assert desc.get("InstanceId") == nodes[0], "State Manager must bind the association to the first instance"

    # Planned only: State Manager updates no association made with InstanceId in place.
    kept = _plan(cfn, stack_id, "renote", body, _params(nodes[0], "two"), ctx)
    cfn.delete_change_set(StackName=stack_id, ChangeSetName="renote")
    assert (kept["Action"], kept["Replacement"]) == ("Modify", "False"), (
        f"a Parameters change must be planned in place; got {(kept['Action'], kept['Replacement'])!r}")

    moved = _plan(cfn, stack_id, "rebind", body, _params(nodes[1], "one"), ctx)
    assert (moved["Action"], moved["Replacement"]) == ("Modify", "True"), (
        f"an InstanceId change must be planned as a replacement; got {(moved['Action'], moved['Replacement'])!r}")
    recreate = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                for d in moved["Details"] if d["Target"].get("Attribute") == "Properties"}
    assert recreate.get("InstanceId") == "Always", (
        f"InstanceId must be the property that always requires recreation; got {recreate!r}")
    cfn.execute_change_set(StackName=stack_id, ChangeSetName="rebind")
    end = _stack_end(cfn, stack_id, ctx)
    assert end == "UPDATE_COMPLETE", f"the InstanceId change must apply; the stack ended {end!r}"

    second = _assoc_id(cfn, stack_id)
    assert _ASSOC_ID.match(second) and second != first, (
        f"the replacement must carry a new AssociationId; same={second == first}")
    desc = ssm.describe_association(AssociationId=second)["AssociationDescription"]
    assert (desc.get("InstanceId"), desc.get("Name"), desc.get("Parameters")) == (
        nodes[1], doc_name, {"note": ["one"]}), (
        "the replacement must bind the same document and parameters to the second instance; got "
        f"instance match={desc.get('InstanceId') == nodes[1]}, {desc.get('Parameters')!r}")
    _until(lambda: _on_instance(ssm, nodes[1], doc_name), lambda ids: ids == [second],
           "the second instance listing exactly the replacement association", ctx, cap=120.0)
    _until(lambda: _on_instance(ssm, nodes[0], doc_name), lambda ids: ids == [],
           "the first instance listing no association of this document", ctx, cap=120.0)
    code, message = _refusal(lambda: ssm.describe_association(AssociationId=first))
    got = (code, message.replace(first, "<id>"))
    assert got == ("AssociationDoesNotExist", "Association <id> does not exist."), (
        f"the replaced AssociationId must be gone; got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
