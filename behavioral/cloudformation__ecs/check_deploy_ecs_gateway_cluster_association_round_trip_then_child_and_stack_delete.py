"""deploy-ecs-gateway-cluster-association-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ecs-gateway-cluster-association-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ecs"]

# ---- CloudFormation helpers ----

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
    """CreateStack tagged with the run name (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name, so the tag value is unique per run. The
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


def stand_in(text, values):
    """``text`` with each run value in ``values`` (longest first) swapped for its placeholder."""
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, values[value])
    return text


def expect_error(fn, code, message, undo=None, values=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, run ``values`` swapped for placeholders.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = stand_in(exc.response["Error"].get("Message") or "", values or {})
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


_LINKED = ("ClientException",
           "Cannot delete gateway with active cluster associations. Disassociate all clusters first.")


def _links(ecs, **scope):
    return paginate(ecs, "list_gateway_cluster_associations", "gatewayClusterAssociations",
                    **scope)


def _listed_gateways(ecs, name):
    rows = paginate(ecs, "list_gateways", "gateways", names=[name])
    return [(g["name"], g["gatewayArn"]) for g in rows if g["name"] == name]


def _template(role, cluster, gateway, associated=True):
    """A role ECS may assume, a two-subnet VPC, a cluster, an internal gateway and the association."""
    resources = {
        "InfraRole": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": role,
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "ecs.amazonaws.com"},
                "Action": "sts:AssumeRole"}]},
            "Policies": [{"PolicyName": "gateway-read", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Action": ["ec2:DescribeSubnets", "ec2:DescribeVpcs",
                               "elasticloadbalancing:DescribeLoadBalancers"],
                    "Resource": "*"}]}}],
        }},
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.61.0.0/16"}},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.61.1.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.61.2.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}}},
        "Cluster": {"Type": "AWS::ECS::Cluster", "Properties": {"ClusterName": cluster}},
        "Gateway": {"Type": "AWS::ECS::Gateway", "Properties": {
            "GatewayName": gateway,
            "InfrastructureRoleArn": {"Fn::GetAtt": ["InfraRole", "Arn"]},
            "DeletionProtection": False,
            "PropagateTags": "NONE",
            "Configuration": {"HostSharedAlb": {
                "Scheme": "internal",
                "MaxAlbCount": 2,
                "HttpDesync": "monitor",
                "NetworkConfiguration": {
                    "Subnets": [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}],
                    "IpAddressType": "ipv4"}}},
            "Tags": [{"Key": "sim2real-gateway", "Value": gateway}],
        }},
    }
    outputs = {
        "GatewayRef": {"Value": {"Ref": "Gateway"}},
        "ClusterArn": {"Value": {"Fn::GetAtt": ["Cluster", "Arn"]}},
    }
    if associated:
        resources["Link"] = {"Type": "AWS::ECS::GatewayClusterAssociations", "Properties": {
            "Gateway": {"Ref": "Gateway"}, "Cluster": {"Ref": "Cluster"}}}
        outputs.update({
            "LinkRef": {"Value": {"Ref": "Link"}},
            "LinkGatewayArn": {"Value": {"Fn::GetAtt": ["Link", "GatewayArn"]}},
            "LinkClusterArn": {"Value": {"Fn::GetAtt": ["Link", "ClusterArn"]}},
            "LinkStatus": {"Value": {"Fn::GetAtt": ["Link", "Status"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation ECS gateway-cluster association reads back through ECS, then deletes.

    The association lists ACTIVE under both its gateway and its cluster and blocks DeleteGateway;
    an update dropping it removes it while both ends remain, and deleting the stack removes them.
    """
    cf = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    stack = ctx.unique_name("sim2real-cfngwa-")
    role = ctx.unique_name("sim2real-cfngwa-role-")
    cluster = ctx.unique_name("sim2real-cfngwa-cl-")
    gateway = ctx.unique_name("sim2real-cfngwa-gw-")

    stack_id = create_stack(ctx, cf, stack, _template(role, cluster, gateway),
                            Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    cluster_arn = f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:cluster/{cluster}"

    # The gateway's Ref against ListGateways by name; its ARN is name-scoped plus a server id.
    listed = until(lambda: _listed_gateways(ecs, gateway), bool)
    assert listed == [(gateway, out["GatewayRef"])], (
        f"ListGateways found {listed!r} for gateway Ref {out['GatewayRef']!r}"
    )
    gateway_arn = listed[0][1]
    prefix = f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:gateway/{gateway}"
    assert gateway_arn.rsplit("/", 1)[0] == prefix, f"gateway ARN {gateway_arn!r} not under {prefix!r}"

    # The association, listed independently from each end, matches its Ref and every GetAtt.
    want = [{"gatewayArn": gateway_arn, "clusterArn": cluster_arn, "status": "ACTIVE"}]
    by_cluster = until(lambda: _links(ecs, cluster=cluster), bool)
    assert by_cluster == want, f"associations of the cluster {by_cluster!r}, expected {want!r}"
    by_gateway = _links(ecs, gateway=gateway_arn)
    assert by_gateway == want, f"associations of the gateway {by_gateway!r}, expected {want!r}"
    assert out["LinkRef"] == f"{gateway_arn}|{cluster}", f"association Ref {out['LinkRef']!r}"
    got_atts = (out["LinkGatewayArn"], out["LinkClusterArn"], out["LinkStatus"])
    assert got_atts == (gateway_arn, cluster_arn, "ACTIVE"), f"association GetAtts {got_atts!r}"
    assert out["ClusterArn"] == cluster_arn, f"cluster GetAtt Arn {out['ClusterArn']!r}"

    # The gateway the association names carries the template's settings.
    subnets = sorted(
        cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"]["PhysicalResourceId"]
        for logical in ("SubnetA", "SubnetB")
    )
    gw = ecs.describe_gateway(gateway=gateway_arn)["gateway"]
    alb = gw["configuration"]["hostSharedAlb"]
    got = {
        "name": gw["name"], "status": gw["status"], "accessType": gw["accessType"],
        "deletionProtection": gw["deletionProtection"], "propagateTags": gw["propagateTags"],
        "infrastructureRoleArn": gw["infrastructureRoleArn"], "scheme": alb["scheme"],
        "maxAlbCount": alb["maxAlbCount"], "httpDesync": alb["httpDesync"],
        "subnets": sorted(alb["networkConfiguration"]["subnets"]),
        "ipAddressType": alb["networkConfiguration"]["ipAddressType"],
    }
    expected = {
        "name": gateway, "status": "ACTIVE", "accessType": "PRIVATE",
        "deletionProtection": False, "propagateTags": "NONE",
        "infrastructureRoleArn": f"arn:{partition}:iam::{ctx.account}:role/{role}",
        "scheme": "internal", "maxAlbCount": 2, "httpDesync": "monitor",
        "subnets": subnets, "ipAddressType": "ipv4",
    }
    assert got == expected, f"gateway reads {got!r}, expected {expected!r}"
    user_tags = {t["key"]: t.get("value") for t in gw.get("tags", [])
                 if not t["key"].startswith("aws:")}
    assert user_tags == {"sim2real": stack, "sim2real-gateway": gateway}, f"gateway tags {user_tags!r}"

    # The association's use: ECS refuses to delete a gateway that still has one, and it stays.
    expect_error(lambda: ecs.delete_gateway(gateway=gateway_arn), *_LINKED)
    still = ecs.describe_gateway(gateway=gateway_arn)["gateway"]["status"]
    assert still == "ACTIVE", f"gateway after the refused delete is {still!r}"

    # Child before parent: an update dropping only the association removes it from both ends.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(role, cluster, gateway, False),
                    Capabilities=["CAPABILITY_NAMED_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"association-removing update ended {status!r}"
    left = until(lambda: (_links(ecs, gateway=gateway_arn), _links(ecs, cluster=cluster)),
                 lambda r: r == ([], []))
    assert left == ([], []), f"associations after the update {left!r}"
    after = ecs.describe_gateway(gateway=gateway_arn)["gateway"]
    assert (after["gatewayArn"], after["status"]) == (gateway_arn, "ACTIVE"), (
        f"gateway after the update {(after['gatewayArn'], after['status'])!r}"
    )
    clusters = ecs.describe_clusters(clusters=[cluster])["clusters"]
    assert [(c["clusterArn"], c["status"]) for c in clusters] == [(cluster_arn, "ACTIVE")], (
        f"cluster after the update {clusters!r}"
    )

    # Deleting the stack removes the gateway and retires the cluster.
    delete_stack(cf, stack_id)
    until_raises(lambda: ecs.describe_gateway(gateway=gateway_arn))
    expect_error(lambda: ecs.describe_gateway(gateway=gateway_arn), "ClientException",
                 "No gateway found with name <gateway> for account <account>",
                 values={gateway: "<gateway>", ctx.account: "<account>"})
    gone = until(lambda: [c["status"] for c in ecs.describe_clusters(clusters=[cluster])["clusters"]],
                 lambda r: r == ["INACTIVE"])
    assert gone == ["INACTIVE"], f"cluster after the stack delete {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
