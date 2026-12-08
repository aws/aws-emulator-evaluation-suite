"""deploy-dax-cluster-round-trip-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-dax-cluster-round-trip-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "dax"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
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
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by name; a stack never accepted is nothing to delete."""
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
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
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
    """Assert ``fn()`` raises exactly ``(code, message)``, each run-made name read as ``<name>``."""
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


# ---- Check-specific: the template, then run(). ----

_NODE_TYPE = "dax.t3.small"
_WINDOW = "sun:05:00-sun:06:00"
# A DAX cluster takes several minutes to reach available; the stack waits on it.
_CREATE_WAIT_S = 1500.0


def _cache_template(cluster, subnet_group, param_group, description):
    """VPC, subnet group, parameter group, role and one-node TLS cluster with SSE."""
    partition_acct = "arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}"
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": "10.83.0.0/16",
            "Tags": [{"Key": "Name", "Value": cluster}],
        }},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.1.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.2.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]},
        }},
        "CacheSg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real dax nodes, no ingress",
            "VpcId": {"Ref": "Net"},
        }},
        "Subnets": {"Type": "AWS::DAX::SubnetGroup", "Properties": {
            "SubnetGroupName": subnet_group,
            "SubnetIds": [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}],
        }},
        "Params": {"Type": "AWS::DAX::ParameterGroup", "Properties": {
            "ParameterGroupName": param_group,
            "Description": "sim2real dax parameters",
        }},
        "CacheRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "dax.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }]},
            "Policies": [{"PolicyName": "read-one-table", "PolicyDocument": {
                "Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Action": ["dynamodb:GetItem"],
                    "Resource": {"Fn::Sub": partition_acct + ":table/" + cluster},
                }]}}],
        }},
        "Cache": {"Type": "AWS::DAX::Cluster", "Properties": {
            "ClusterName": cluster,
            "Description": description,
            "NodeType": _NODE_TYPE,
            "ReplicationFactor": 1,
            "IAMRoleARN": {"Fn::GetAtt": ["CacheRole", "Arn"]},
            "SubnetGroupName": {"Ref": "Subnets"},
            "ParameterGroupName": {"Ref": "Params"},
            "SecurityGroupIds": [{"Fn::GetAtt": ["CacheSg", "GroupId"]}],
            "SSESpecification": {"SSEEnabled": True},
            "ClusterEndpointEncryptionType": "TLS",
            "NetworkType": "ipv4",
            "PreferredMaintenanceWindow": _WINDOW,
            "Tags": {"sim2real-dax-cluster": cluster},
        }},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "CacheRef": {"Value": {"Ref": "Cache"}},
            "CacheArn": {"Value": {"Fn::GetAtt": ["Cache", "Arn"]}},
            "Discovery": {"Value": {"Fn::GetAtt": ["Cache", "ClusterDiscoveryEndpoint"]}},
            "DiscoveryUrl": {"Value": {"Fn::GetAtt": ["Cache", "ClusterDiscoveryEndpointURL"]}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["CacheRole", "Arn"]}},
            "SgId": {"Value": {"Fn::GetAtt": ["CacheSg", "GroupId"]}},
        },
    })


def _listed_clusters(dax, name):
    """Every cluster of that name across all DescribeClusters pages."""
    return [c for c in paginate(dax, "describe_clusters", "Clusters") if c["ClusterName"] == name]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DAX cluster reads back through DAX with every templated property.

    Ref, Arn and the discovery endpoint match DescribeClusters; deleting the stack removes it.
    """
    cf = ctx.client("cloudformation")
    dax = ctx.client("dax")
    stack = ctx.unique_name("sim2real-cfndax-cl-")
    # DAX cluster names are at most 20 characters: the prefix plus 12 hex digits is exactly 20.
    cluster = ctx.unique_name("sim2real")
    subnet_group = ctx.unique_name("sim2real-cfndax-sng-")
    param_group = ctx.unique_name("sim2real-cfndax-pg-")
    description = f"sim2real cache {cluster}"

    stack_id = create_stack(ctx, cf, stack,
                            _cache_template(cluster, subnet_group, param_group, description),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_CREATE_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    want_arn = f"arn:{partition}:dax:{ctx.region}:{ctx.account}:cache/{cluster}"
    assert out["CacheRef"] == cluster, f"Ref {out['CacheRef']!r} != cluster name {cluster!r}"

    listed = until(lambda: _listed_clusters(dax, cluster), bool)
    assert len(listed) == 1, f"DescribeClusters lists {len(listed)} clusters named {cluster!r}"
    got = listed[0]
    assert (out["CacheArn"], got["ClusterArn"]) == (want_arn, want_arn), (
        f"GetAtt Arn {out['CacheArn']!r}, ClusterArn {got['ClusterArn']!r}, want {want_arn!r}"
    )
    endpoint = got["ClusterDiscoveryEndpoint"]
    assert out["Discovery"] == f"{endpoint['Address']}:{endpoint['Port']}", (
        f"GetAtt ClusterDiscoveryEndpoint {out['Discovery']!r}, DAX endpoint {endpoint!r}"
    )
    assert out["DiscoveryUrl"] == endpoint["URL"], (
        f"GetAtt ClusterDiscoveryEndpointURL {out['DiscoveryUrl']!r}, DAX URL {endpoint['URL']!r}"
    )

    read = {
        "Status": got["Status"],
        "Description": got.get("Description"),
        "NodeType": got["NodeType"],
        "TotalNodes": got["TotalNodes"],
        "IamRoleArn": got["IamRoleArn"],
        "SubnetGroup": got["SubnetGroup"],
        "ParameterGroup": got["ParameterGroup"]["ParameterGroupName"],
        "SecurityGroups": [g["SecurityGroupIdentifier"] for g in got["SecurityGroups"]],
        "SSE": got["SSEDescription"]["Status"],
        "Encryption": got["ClusterEndpointEncryptionType"],
        "NetworkType": got.get("NetworkType"),
        "Window": got["PreferredMaintenanceWindow"],
    }
    want = {
        "Status": "available",
        "Description": description,
        "NodeType": _NODE_TYPE,
        "TotalNodes": 1,
        "IamRoleArn": out["RoleArn"],
        "SubnetGroup": subnet_group,
        "ParameterGroup": param_group,
        "SecurityGroups": [out["SgId"]],
        "SSE": "ENABLED",
        "Encryption": "TLS",
        "NetworkType": "ipv4",
        "Window": _WINDOW,
    }
    assert read == want, f"DAX reads {read!r}, the template declared {want!r}"

    tag_rows = paginate(dax, "list_tags", "Tags", ResourceName=got["ClusterArn"])
    cluster_tags = {t["Key"]: t["Value"] for t in tag_rows}
    want_tags = {"sim2real-dax-cluster": cluster, "sim2real": stack}
    assert cluster_tags == want_tags, f"cluster tags {cluster_tags!r}, expected {want_tags!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: dax.describe_clusters(ClusterNames=[cluster]))
    not_found = ("ClusterNotFoundFault", "Cluster <name> not found.")
    expect_error(lambda: dax.describe_clusters(ClusterNames=[cluster]), *not_found, cluster)
    gone = _listed_clusters(dax, cluster)
    assert gone == [], f"DescribeClusters still lists {len(gone)} cluster(s) after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
