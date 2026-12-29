"""deploy-lambda-network-connector-name-change-replaces-connector."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-network-connector-name-change-replaces-connector"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda-core"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_STACK_BUDGET_S = 900.0
_NETWORK = ("10.73.0.0/16", "10.73.8.0/24")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
}
#: What the connector's operator role does with network interfaces in the stack's own subnet.
_ENI_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:DescribeNetworkInterfaces",
        "ec2:AttachNetworkInterface", "ec2:DetachNetworkInterface", "ec2:DescribeSubnets",
        "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs", "ec2:AssignPrivateIpAddresses",
        "ec2:UnassignPrivateIpAddresses",
    ]}],
}


def _template(connector_name, zone):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _NETWORK[0]}},
            "Egress": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": _NETWORK[1], "AvailabilityZone": zone}},
            "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real egress group", "VpcId": {"Ref": "Network"}}},
            "Operator": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": _ASSUME,
                "Policies": [{"PolicyName": "eni-access", "PolicyDocument": _ENI_ACCESS}]}},
            "Connector": {"Type": "AWS::Lambda::NetworkConnector", "Properties": {
                "Name": connector_name,
                "OperatorRole": {"Fn::GetAtt": ["Operator", "Arn"]},
                "Configuration": {"VpcEgressConfiguration": {
                    "SubnetIds": [{"Ref": "Egress"}],
                    "SecurityGroupIds": [{"Ref": "Group"}],
                    "NetworkProtocol": "IPv4",
                    "AssociatedComputeResourceTypes": ["MicroVm"],
                }},
            }},
        },
        "Outputs": {
            "ConnectorArn": {"Value": {"Ref": "Connector"}},
            "SubnetId": {"Value": {"Ref": "Egress"}},
        },
    })


def _named(core, connector_name):
    """``(Arn, State)`` of every listed connector named ``connector_name``, across all pages."""
    return [(c["Arn"], c["State"]) for c in paginate(core, "list_network_connectors",
                                                     "NetworkConnectors")
            if c["Name"] == connector_name]


def _connector_arn(ctx, stack_id):
    """The ARN pattern of a connector in this account and Region; Lambda mints its id."""
    partition = stack_id.split(":")[1]
    return (rf"arn:{re.escape(partition)}:lambda:{re.escape(ctx.region)}:"
            rf"{re.escape(ctx.account)}:network-connector:[A-Za-z0-9_-]+")


def _zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "this Region reports no available Availability Zone"
    return zones[0]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an AWS::Lambda::NetworkConnector replaces it: Name is create-only, so a connector
    with a new ARN and the same egress subnet takes its place and the old one is deleted.
    """
    cf = ctx.client("cloudformation")
    core = ctx.client("lambda-core")
    first_name = ctx.unique_name("sim2real-xsvc-nc-one-")
    second_name = ctx.unique_name("sim2real-xsvc-nc-two-")
    zone = _zone(ctx.client("ec2"))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ncname-"),
                            _template(first_name, zone), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    before = stack_outputs(cf, stack_id)
    assert re.fullmatch(_connector_arn(ctx, stack_id), before["ConnectorArn"]), (
        f"Ref of the connector is {before['ConnectorArn']!r}")
    assert re.fullmatch(r"subnet-[0-9a-f]+", before["SubnetId"]), (
        f"Ref of the subnet is {before['SubnetId']!r}")
    old = core.get_network_connector(Identifier=first_name)
    subnets = old["Configuration"]["VpcEgressConfiguration"]["SubnetIds"]
    assert (old["Arn"], old["Name"], old["State"], subnets) == (
        before["ConnectorArn"], first_name, "ACTIVE", [before["SubnetId"]]), (
        f"before the rename Ref {before['ConnectorArn']!r}, GetNetworkConnector "
        f"{(old['Arn'], old['Name'], old['State'], subnets)!r}")

    made = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-rename",
                                ChangeSetType="UPDATE", TemplateBody=_template(second_name, zone),
                                Capabilities=["CAPABILITY_IAM"])
    plan = until(lambda: cf.describe_change_set(ChangeSetName=made["Id"]),
                 lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0)
    assert plan["Status"] == "CREATE_COMPLETE", (
        f"change set ended {plan['Status']!r}: {plan.get('StatusReason')!r}")
    rows = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement"),
             [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
              for d in c["ResourceChange"].get("Details", [])])
            for c in plan["Changes"]]
    assert rows == [("Connector", "Modify", "True", [("Name", "Always")])], (
        f"the change set plans {rows!r}")
    cf.execute_change_set(ChangeSetName=made["Id"])
    status = wait_stack(cf, stack_id, timeout_s=_STACK_BUDGET_S)
    assert status == "UPDATE_COMPLETE", (
        f"the rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")

    after = stack_outputs(cf, stack_id)
    assert re.fullmatch(_connector_arn(ctx, stack_id), after["ConnectorArn"]), (
        f"Ref of the renamed connector is {after['ConnectorArn']!r}")
    new = core.get_network_connector(Identifier=second_name)
    moved = new["Configuration"]["VpcEgressConfiguration"]["SubnetIds"]
    assert (new["Arn"], new["Name"], new["State"], moved) == (
        after["ConnectorArn"], second_name, "ACTIVE", [before["SubnetId"]]), (
        f"after the rename Ref {after['ConnectorArn']!r}, GetNetworkConnector "
        f"{(new['Arn'], new['Name'], new['State'], moved)!r}")
    assert new["Arn"] != old["Arn"], f"the renamed connector kept the ARN {old['Arn']!r}"
    listed = until(lambda: (_named(core, second_name), _named(core, first_name)),
                   lambda pair: pair == ([(new["Arn"], "ACTIVE")], []), timeout_s=120.0)
    assert listed == ([(new["Arn"], "ACTIVE")], []), (
        f"ListNetworkConnectors for the new and old names: {listed!r}")
    until_raises(lambda: core.get_network_connector(Identifier=first_name))
    absent = ("ResourceNotFoundException", f"Network connector not found: {first_name}")
    expect_error(lambda: core.get_network_connector(Identifier=first_name), *absent)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
