"""deploy-redshift-endpointaccess-reads-back-then-absent-after-stack-delete."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-redshift-endpointaccess-reads-back-then-absent-after-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "redshift"]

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


def expect_error(fn, code, message, *names, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each run name in ``names`` read <name>.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the templates, then run(). ----

_PORT = 5439
_CLUSTER_WAIT_S = 1500.0
_ENDPOINT_WAIT_S = 1500.0


def _cluster_template(vpc_id, subnet_ids, cluster_id, subnet_group):
    """An RA3 single-node private cluster with relocation on, in its own subnet group and group."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"OwnerPassword": {"Type": "String", "NoEcho": True}},
        "Resources": {
            "ClusterGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": f"{cluster_id} cluster, no inbound rule",
                "VpcId": vpc_id,
            }},
            "SubnetGroup": {"Type": "AWS::Redshift::ClusterSubnetGroup", "Properties": {
                "Description": subnet_group,
                "SubnetIds": subnet_ids,
            }},
            "Cluster": {"Type": "AWS::Redshift::Cluster", "DeletionPolicy": "Delete",
                        "Properties": {
                "ClusterIdentifier": cluster_id,
                "ClusterType": "single-node",
                "NodeType": "ra3.large",
                "DBName": "dev",
                "MasterUsername": "epadmin",
                "MasterUserPassword": {"Ref": "OwnerPassword"},
                "Port": _PORT,
                "AvailabilityZoneRelocation": True,
                "PubliclyAccessible": False,
                "ClusterSubnetGroupName": {"Ref": "SubnetGroup"},
                "VpcSecurityGroupIds": [{"Ref": "ClusterGroup"}],
            }},
        },
        "Outputs": {
            "ClusterRef": {"Value": {"Ref": "Cluster"}},
            "SubnetGroupRef": {"Value": {"Ref": "SubnetGroup"}},
        },
    })


def _owner_password():
    """A throwaway admin password Redshift accepts: upper, lower and digits, passed NoEcho."""
    return [{"ParameterKey": "OwnerPassword",
             "ParameterValue": "Rs1" + secrets.token_hex(16)}]


def _endpoint_template(vpc_id, vpc_cidr, cluster_id, subnet_group, endpoint):
    """A Redshift-managed VPC endpoint behind a group admitting only the VPC's own range."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "EndpointGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": f"{endpoint} endpoint, VPC range only",
                "VpcId": vpc_id,
                "SecurityGroupIngress": [{"IpProtocol": "tcp", "FromPort": _PORT,
                                          "ToPort": _PORT, "CidrIp": vpc_cidr}],
            }},
            "Endpoint": {"Type": "AWS::Redshift::EndpointAccess", "Properties": {
                "EndpointName": endpoint,
                "ClusterIdentifier": cluster_id,
                "SubnetGroupName": subnet_group,
                "VpcSecurityGroupIds": [{"Ref": "EndpointGroup"}],
            }},
        },
        "Outputs": {
            "EndpointRef": {"Value": {"Ref": "Endpoint"}},
            "GroupRef": {"Value": {"Ref": "EndpointGroup"}},
            "Address": {"Value": {"Fn::GetAtt": ["Endpoint", "Address"]}},
            "VpcEndpointId": {"Value": {"Fn::GetAtt": ["Endpoint", "VpcEndpoint.VpcEndpointId"]}},
            "VpcId": {"Value": {"Fn::GetAtt": ["Endpoint", "VpcEndpoint.VpcId"]}},
        },
    })


def _own_endpoints(redshift, cluster_id, endpoint):
    rows = paginate(redshift, "describe_endpoint_access", "EndpointAccessList",
                    ClusterIdentifier=cluster_id)
    return [r for r in rows if r.get("EndpointName") == endpoint]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Redshift endpoint access reads back through Redshift with every property.

    Ref and GetAtt values equal what DescribeEndpointAccess lists for the cluster, and once the
    stack is deleted the endpoint is gone while its cluster still answers.
    """
    cf = ctx.client("cloudformation")
    redshift = ctx.client("redshift")
    net = ctx.network()
    subnet_ids = net.subnet_ids[:2]
    assert len(subnet_ids) == 2, f"the network has {len(net.subnet_ids)} subnets, need two zones"
    cluster_id = ctx.unique_name("sim2real-rsepc-")
    subnet_group = ctx.unique_name("sim2real-rsepsg-")
    endpoint = ctx.unique_name("sim2real-rsep-")

    cluster_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-rsepcl-"),
                                 _cluster_template(net.vpc_id, subnet_ids, cluster_id,
                                                   subnet_group),
                                 Parameters=_owner_password())
    status = wait_stack(cf, cluster_stack, timeout_s=_CLUSTER_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"cluster stack ended {status!r}: {decisive_rows(stack_events(cf, cluster_stack))!r}"
    )
    cluster_out = stack_outputs(cf, cluster_stack)
    assert cluster_out["ClusterRef"] == cluster_id, f"cluster Ref {cluster_out['ClusterRef']!r}"
    subnet_group_ref = cluster_out["SubnetGroupRef"]

    endpoint_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-rsepst-"),
                                  _endpoint_template(net.vpc_id, net.cidr, cluster_id,
                                                     subnet_group_ref, endpoint))
    status = wait_stack(cf, endpoint_stack, timeout_s=_ENDPOINT_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"endpoint stack ended {status!r}: {decisive_rows(stack_events(cf, endpoint_stack))!r}"
    )
    out = stack_outputs(cf, endpoint_stack)
    assert out["EndpointRef"] == endpoint, f"endpoint Ref {out['EndpointRef']!r} != {endpoint!r}"

    # Ref against the cluster's independent endpoint listing, polled until it settles active.
    listed = until(lambda: _own_endpoints(redshift, cluster_id, endpoint),
                   lambda rows: len(rows) == 1 and rows[0].get("EndpointStatus") == "active")
    row = listed[0]
    got = {k: row.get(k) for k in ("ClusterIdentifier", "SubnetGroupName", "ResourceOwner",
                                    "Port", "EndpointStatus")}
    want = {"ClusterIdentifier": cluster_id, "SubnetGroupName": subnet_group_ref,
            "ResourceOwner": ctx.account, "Port": _PORT, "EndpointStatus": "active"}
    assert got == want, f"endpoint reads {got!r}, expected {want!r}"
    groups = sorted(g.get("VpcSecurityGroupId") for g in row.get("VpcSecurityGroups", []))
    assert groups == [out["GroupRef"]], (
        f"endpoint security groups {groups!r}, template declared {out['GroupRef']!r}"
    )

    # Read-only GetAtt values equal the service's: the address and the managed VPC endpoint.
    vpce = row.get("VpcEndpoint") or {}
    got_atts = (out["Address"], out["VpcEndpointId"], out["VpcId"])
    want_atts = (row.get("Address"), vpce.get("VpcEndpointId"), net.vpc_id)
    assert got_atts == want_atts and vpce.get("VpcId") == net.vpc_id, (
        f"GetAtt (Address, VpcEndpointId, VpcId) {got_atts!r}, Redshift {want_atts!r}, "
        f"endpoint VPC matches the network: {vpce.get('VpcId') == net.vpc_id!r}"
    )
    nic_subnets = sorted({n.get("SubnetId") for n in vpce.get("NetworkInterfaces", [])})
    assert nic_subnets and set(nic_subnets) <= set(subnet_ids), (
        f"endpoint interfaces sit in {nic_subnets!r}, outside the subnet group {subnet_ids!r}"
    )

    # Deleting the endpoint's stack removes the endpoint while its cluster still answers.
    delete_stack(cf, endpoint_stack)
    until(lambda: _own_endpoints(redshift, cluster_id, endpoint), lambda rows: rows == [])
    # The endpoint's run-unique name is masked; the code and the rest of the wording are exact.
    read_gone = ("EndpointNotFound", "Endpoint <name> can't be found")
    delete_gone = ("EndpointNotFound", "The endpoint name <name> can't be found.")
    expect_error(lambda: redshift.describe_endpoint_access(EndpointName=endpoint), *read_gone,
                 endpoint)
    expect_error(lambda: redshift.delete_endpoint_access(EndpointName=endpoint), *delete_gone,
                 endpoint)
    clusters = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"]
    ids = [c.get("ClusterIdentifier") for c in clusters]
    assert ids == [cluster_id], f"the cluster lists {len(ids)} entries after its endpoint went"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
