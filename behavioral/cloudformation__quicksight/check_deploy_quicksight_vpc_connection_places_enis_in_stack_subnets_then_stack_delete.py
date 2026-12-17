"""deploy-quicksight-vpc-connection-places-enis-in-stack-subnets-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-vpc-connection-places-enis-in-stack-subnets-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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
    """CreateStack tagged sim2real=<name>, with its delete registered before the call.

    A stack AWS accepted is deleted even if the call raises.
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


# ---- Check-specific: the template, then run(). ----

_QS_LIVE = frozenset({"ACCOUNT_CREATED", "ENABLED"})
_QS_ABSENT = frozenset({"UNSUBSCRIBED"})


def _qs_subscription_state(qs, account):
    """The account's QuickSight subscription status; an account never subscribed reads UNSUBSCRIBED."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "UNSUBSCRIBED"
    return info["AccountSubscriptionStatus"]


def _qs_await(qs, account, wanted, timeout_s):
    """Poll the subscription status until it is in ``wanted``, backing off from 2 s to 15 s."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        state = _qs_subscription_state(qs, account)
        if state in wanted:
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {state!r} after {timeout_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _qs_cancel(qs, account):
    """Turn off termination protection, cancel the subscription this check made, await UNSUBSCRIBED."""
    state = _qs_await(qs, account, _QS_LIVE | _QS_ABSENT | {"ACCOUNT_CREATION_FAILED",
                                                            "UNSUBSCRIBE_IN_PROGRESS"}, 300.0)
    if state in _QS_ABSENT:
        return
    if state in _QS_LIVE:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    _qs_await(qs, account, _QS_ABSENT, 600.0)


def _qs_subscribe_if_absent(ctx, qs):
    """Use the account's QuickSight subscription, or make one (cancelled in teardown) when it has none.

    Returns True only when this check made the subscription.
    """
    account = ctx.account
    state = _qs_subscription_state(qs, account)
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        state = _qs_await(qs, account, _QS_ABSENT, 600.0)
    if state not in _QS_ABSENT:
        # A subscription someone else made, live or still being created: used, never cancelled.
        _qs_await(qs, account, _QS_LIVE, 300.0)
        return False
    # A cancelled subscription's account name stays reserved, so every run picks a fresh one.
    qs.create_account_subscription(
        AwsAccountId=account,
        AccountName=ctx.unique_name("sim2real-xsvc-cfnqs-"),
        NotificationEmail="quicksight-owner@example.net",
        AuthenticationMethod="IAM_ONLY",
        Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda: _qs_cancel(qs, account))
    state = _qs_await(qs, account, _QS_LIVE | {"ACCOUNT_CREATION_FAILED"}, 300.0)
    assert state in _QS_LIVE, f"QuickSight subscription ended {state!r}"
    return True


def _template(conn_id, name, resolver):
    eni_actions = ["ec2:CreateNetworkInterface", "ec2:ModifyNetworkInterfaceAttribute",
                   "ec2:DeleteNetworkInterface", "ec2:DescribeSubnets",
                   "ec2:DescribeSecurityGroups"]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.94.0.0/16"}},
            "LeftSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.94.10.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
            "RightSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.94.20.0/24",
                "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real QuickSight VPC connection, no ingress",
                "VpcId": {"Ref": "Net"}}},
            "EniRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "quicksight.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "manage-connection-enis", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": eni_actions, "Resource": "*"}]}}]}},
            "Connection": {"Type": "AWS::QuickSight::VPCConnection", "Properties": {
                "AwsAccountId": {"Ref": "AWS::AccountId"},
                "VPCConnectionId": conn_id,
                "Name": name,
                "RoleArn": {"Fn::GetAtt": ["EniRole", "Arn"]},
                "SubnetIds": [{"Ref": "LeftSubnet"}, {"Ref": "RightSubnet"}],
                "SecurityGroupIds": [{"Ref": "Guard"}],
                "DnsResolvers": [resolver],
                "Tags": [{"Key": "sim2real-connection", "Value": conn_id}],
            }},
        },
        "Outputs": {
            "ConnRef": {"Value": {"Ref": "Connection"}},
            "ConnArn": {"Value": {"Fn::GetAtt": ["Connection", "Arn"]}},
            "ConnVpc": {"Value": {"Fn::GetAtt": ["Connection", "VPCId"]}},
            "NetId": {"Value": {"Ref": "Net"}},
            "Subnets": {"Value": {"Fn::Join": [",", [{"Ref": "LeftSubnet"},
                                                     {"Ref": "RightSubnet"}]]}},
            "GuardId": {"Value": {"Ref": "Guard"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["EniRole", "Arn"]}},
        },
    })


def _connections(qs, account):
    """Every ListVPCConnections summary, following NextToken (the operation has no paginator)."""
    found, token = {}, None
    while True:
        page = qs.list_vpc_connections(AwsAccountId=account,
                                       **({"NextToken": token} if token else {}))
        found.update({c["VPCConnectionId"]: c for c in page.get("VPCConnectionSummaries", [])})
        token = page.get("NextToken")
        if not token:
            return found


def _view(conn):
    return {
        "Name": conn.get("Name"),
        "VPCId": conn.get("VPCId"),
        "SecurityGroupIds": conn.get("SecurityGroupIds"),
        "DnsResolvers": conn.get("DnsResolvers"),
        "RoleArn": conn.get("RoleArn"),
        "Status": conn.get("Status"),
        "AvailabilityStatus": conn.get("AvailabilityStatus"),
        "Subnets": sorted((n["SubnetId"], n["Status"]) for n in conn.get("NetworkInterfaces", [])),
    }


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation QuickSight VPC connection puts one QuickSight ENI in each stack subnet.

    Its VPC, subnets, group, resolver, role and tags match; a rename keeps the connection;
    deleting the stack marks it DELETED and its ENIs are gone from EC2.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    ec2 = ctx.client("ec2")
    _qs_subscribe_if_absent(ctx, qs)
    stack = ctx.unique_name("sim2real-xsvc-cfnqs-vpcc-")
    conn_id = ctx.unique_name("sim2real-xsvc-vpcconn-")

    stack_id = create_stack(ctx, cf, stack, _template(conn_id, f"{conn_id} first", "10.94.10.53"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:vpcConnection/{conn_id}"
    subnets = sorted(out["Subnets"].split(","))
    ref = f"{ctx.account}|{conn_id}"
    assert (out["ConnRef"], out["ConnArn"], out["ConnVpc"]) == (ref, arn, out["NetId"]), (
        f"Ref/Arn/VPCId {out['ConnRef']!r}/{out['ConnArn']!r}/{out['ConnVpc']!r}, expected "
        f"{ref!r}/{arn!r}/{out['NetId']!r}"
    )

    listed = until(lambda: _connections(qs, ctx.account), lambda c: conn_id in c)
    assert listed[conn_id].get("Arn") == arn, f"listed Arn {listed[conn_id].get('Arn')!r}"
    conn = qs.describe_vpc_connection(AwsAccountId=ctx.account,
                                      VPCConnectionId=conn_id)["VPCConnection"]
    want = {"Name": f"{conn_id} first", "VPCId": out["NetId"], "SecurityGroupIds": [out["GuardId"]],
            "DnsResolvers": ["10.94.10.53"], "RoleArn": out["RoleArn"],
            "Status": "CREATION_SUCCESSFUL", "AvailabilityStatus": "AVAILABLE",
            "Subnets": [(s, "AVAILABLE") for s in subnets]}
    assert (conn["Arn"], _view(conn)) == (arn, want), (
        f"DescribeVPCConnection {conn['Arn']!r} {_view(conn)!r}, expected {want!r}"
    )
    conn_tags = {t["Key"]: t["Value"] for t in
                 qs.list_tags_for_resource(ResourceArn=arn).get("Tags", [])}
    assert conn_tags == {"sim2real": stack, "sim2real-connection": conn_id}, f"tags {conn_tags!r}"

    # EC2 sees the connection's interfaces: QuickSight-managed, in use, in its subnets and group.
    eni_ids = sorted(n["NetworkInterfaceId"] for n in conn["NetworkInterfaces"])
    enis = paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                    Filters=[{"Name": "vpc-id", "Values": [out["NetId"]]}])
    seen = sorted((n["NetworkInterfaceId"], n["SubnetId"], n.get("InterfaceType"), n["Status"],
                   tuple(g["GroupId"] for g in n.get("Groups", []))) for n in enis)
    by_eni = {n["NetworkInterfaceId"]: n["SubnetId"] for n in conn["NetworkInterfaces"]}
    want_enis = sorted((e, by_eni[e], "quicksight", "in-use", (out["GuardId"],)) for e in eni_ids)
    assert seen == want_enis, f"interfaces in the VPC {seen!r}, expected {want_enis!r}"

    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"],
                    TemplateBody=_template(conn_id, f"{conn_id} second", "10.94.10.53"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"rename ended {status!r}"
    renamed = until(lambda: qs.describe_vpc_connection(
        AwsAccountId=ctx.account, VPCConnectionId=conn_id)["VPCConnection"],
        lambda c: c.get("Name") == f"{conn_id} second" and not c["Status"].endswith("PROGRESS"))
    assert (renamed["CreatedTime"], renamed["Status"]) == (conn["CreatedTime"],
                                                          "UPDATE_SUCCESSFUL"), (
        f"after the rename: created {renamed['CreatedTime']!r}, status {renamed['Status']!r}"
    )

    delete_stack(cf, stack_id)
    after = until(lambda: qs.describe_vpc_connection(
        AwsAccountId=ctx.account, VPCConnectionId=conn_id)["VPCConnection"],
        lambda c: c["Status"] == "DELETED")
    ended = (after["AvailabilityStatus"],
             sorted(n["Status"] for n in after.get("NetworkInterfaces", [])))
    assert ended == ("UNAVAILABLE", ["DELETED", "DELETED"]), f"deleted connection reads {ended!r}"
    left = paginate(ec2, "describe_network_interfaces", "NetworkInterfaces",
                    Filters=[{"Name": "network-interface-id", "Values": eni_ids}])
    assert left == [], f"connection interfaces still in EC2: {[n['Status'] for n in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
