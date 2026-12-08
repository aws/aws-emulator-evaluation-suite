"""deploy-ec2-verified-access-cidr-endpoint-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-verified-access-cidr-endpoint-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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


# The template and the check

_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDRS = ("10.71.0.0/24", "10.71.1.0/24")
_ENDPOINT_CIDR = "10.71.0.0/24"
_PORT_RANGES = [{"FromPort": 22, "ToPort": 22}, {"FromPort": 5432, "ToPort": 5433}]
_ISSUER = "https://idp.sim2real.example.com"


def _cedar(policy_ref):
    return f"permit(principal, action, resource) when {{ context.{policy_ref}.email_verified == true }};"


def _template(policy_ref, endpoint_tag, with_endpoint=True):
    """Network, native-application OIDC trust provider, instance, group and a cidr endpoint."""
    def name_tag(logical):
        return [{"Key": "Name", "Value": {"Fn::Sub": f"${{AWS::StackName}}-{logical}"}}]

    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
            "CidrBlock": _VPC_CIDR, "Tags": name_tag("vpc")}},
        "SubnetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDRS[0],
            "AvailabilityZone": {"Ref": "ZoneA"}, "Tags": name_tag("subnet-a")}},
        "SubnetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDRS[1],
            "AvailabilityZone": {"Ref": "ZoneB"}, "Tags": name_tag("subnet-b")}},
        "EndpointSg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "GroupDescription": "sim2real verified access endpoint",
            "Tags": name_tag("sg")}},
        "TrustProvider": {"Type": "AWS::EC2::VerifiedAccessTrustProvider", "Properties": {
            "TrustProviderType": "user", "UserTrustProviderType": "oidc",
            "PolicyReferenceName": policy_ref,
            "NativeApplicationOidcOptions": {
                "Issuer": _ISSUER,
                "AuthorizationEndpoint": f"{_ISSUER}/oauth2/authorize",
                "TokenEndpoint": f"{_ISSUER}/oauth2/token",
                "UserInfoEndpoint": f"{_ISSUER}/oauth2/userinfo",
                "PublicSigningKeyEndpoint": f"{_ISSUER}/oauth2/jwks",
                "ClientId": "sim2real-native-client",
                "ClientSecret": {"Ref": "ClientSecret"},
                "Scope": "openid email",
            },
            "Tags": name_tag("tp")}},
        "Instance": {"Type": "AWS::EC2::VerifiedAccessInstance", "Properties": {
            "VerifiedAccessTrustProviderIds": [{"Ref": "TrustProvider"}],
            "Description": {"Ref": "AWS::StackName"}, "Tags": name_tag("instance")}},
        "Group": {"Type": "AWS::EC2::VerifiedAccessGroup", "Properties": {
            "VerifiedAccessInstanceId": {"Ref": "Instance"},
            "Description": {"Ref": "AWS::StackName"}, "Tags": name_tag("group")}},
    }
    outputs = {
        "GroupRef": {"Value": {"Ref": "Group"}},
        "InstanceRef": {"Value": {"Ref": "Instance"}},
        "SubnetARef": {"Value": {"Ref": "SubnetA"}},
        "SubnetBRef": {"Value": {"Ref": "SubnetB"}},
        "SgRef": {"Value": {"Ref": "EndpointSg"}},
    }
    if with_endpoint:
        resources["Endpoint"] = {"Type": "AWS::EC2::VerifiedAccessEndpoint", "Properties": {
            "VerifiedAccessGroupId": {"Ref": "Group"},
            "EndpointType": "cidr",
            "AttachmentType": "vpc",
            "CidrOptions": {
                "Cidr": _ENDPOINT_CIDR, "Protocol": "tcp", "PortRanges": _PORT_RANGES,
                "SubnetIds": [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}],
            },
            "SecurityGroupIds": [{"Ref": "EndpointSg"}],
            "Description": {"Ref": "EndpointDescription"},
            "PolicyEnabled": True,
            "PolicyDocument": _cedar(policy_ref),
            "Tags": [{"Key": "sim2real-endpoint", "Value": endpoint_tag}],
        }}
        outputs["EndpointRef"] = {"Value": {"Ref": "Endpoint"}}
        outputs["EndpointInstanceId"] = {
            "Value": {"Fn::GetAtt": ["Endpoint", "VerifiedAccessInstanceId"]}}
        outputs["EndpointCreationTime"] = {"Value": {"Fn::GetAtt": ["Endpoint", "CreationTime"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "ZoneA": {"Type": "String"},
            "ZoneB": {"Type": "String"},
            "ClientSecret": {"Type": "String", "NoEcho": True},
            "EndpointDescription": {"Type": "String"},
        },
        "Resources": resources,
        "Outputs": outputs,
    })


def _params(zones, secret, description):
    values = {"ZoneA": zones[0], "ZoneB": zones[1], "ClientSecret": secret,
              "EndpointDescription": description}
    return [{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()]


def _two_zones(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed, the Region lists {zones!r}"
    return zones[:2]


def _group_endpoints(ec2, group_id):
    return paginate(ec2, "describe_verified_access_endpoints", "VerifiedAccessEndpoints",
                    VerifiedAccessGroupId=group_id)


def _own_tags(endpoint):
    return {t["Key"]: t["Value"] for t in endpoint.get("Tags", [])
            if not t["Key"].startswith("aws:")}


def _ranges(ranges):
    return sorted((r["FromPort"], r["ToPort"]) for r in ranges)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Verified Access cidr endpoint is a real EC2 endpoint with every templated
    property, and is removed by an update dropping it and then by DeleteStack.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnvae-rt-")
    policy_ref = ctx.unique_name("sim2real_vae_").replace("-", "_")
    endpoint_tag = ctx.unique_name("sim2real-vae-tag-")
    zones = _two_zones(ec2)
    secret = ctx.unique_name("sim2real-secret-")
    first = f"{stack} endpoint"

    stack_id = create_stack(ctx, cf, stack, _template(policy_ref, endpoint_tag),
                            Parameters=_params(zones, secret, first))
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    ep_id, group_id = out["EndpointRef"], out["GroupRef"]

    # Ref against the group's paginated endpoint list, never only a read keyed by the Ref.
    listed = until(lambda: _group_endpoints(ec2, group_id),
                   lambda eps: [e["VerifiedAccessEndpointId"] for e in eps] == [ep_id])
    ep = listed[0]
    got = {
        "group": ep["VerifiedAccessGroupId"], "instance": ep["VerifiedAccessInstanceId"],
        "type": ep["EndpointType"], "attachment": ep["AttachmentType"],
        "cidr": ep["CidrOptions"]["Cidr"], "protocol": ep["CidrOptions"]["Protocol"],
        "ports": _ranges(ep["CidrOptions"]["PortRanges"]),
        "subnets": sorted(ep["CidrOptions"]["SubnetIds"]),
        "sgs": ep["SecurityGroupIds"], "description": ep["Description"],
    }
    want = {
        "group": group_id, "instance": out["InstanceRef"], "type": "cidr", "attachment": "vpc",
        "cidr": _ENDPOINT_CIDR, "protocol": "tcp", "ports": _ranges(_PORT_RANGES),
        "subnets": sorted([out["SubnetARef"], out["SubnetBRef"]]),
        "sgs": [out["SgRef"]], "description": first,
    }
    assert got == want, f"endpoint {ep_id!r} reads {got!r}, expected {want!r}"
    # Read-only GetAtts equal what EC2 reports for the same endpoint.
    assert (out["EndpointInstanceId"], out["EndpointCreationTime"]) == (
        ep["VerifiedAccessInstanceId"], ep["CreationTime"]), (
        f"GetAtt instance/creation {(out['EndpointInstanceId'], out['EndpointCreationTime'])!r}, "
        f"EC2 {(ep['VerifiedAccessInstanceId'], ep['CreationTime'])!r}"
    )
    assert ep["Status"]["Code"] == "active", f"endpoint status {ep['Status']!r}"
    assert _own_tags(ep) == {"sim2real": stack, "sim2real-endpoint": endpoint_tag}, (
        f"endpoint tags {_own_tags(ep)!r}"
    )
    policy = ec2.get_verified_access_endpoint_policy(VerifiedAccessEndpointId=ep_id)
    got_policy = (policy.get("PolicyEnabled"), policy.get("PolicyDocument"))
    assert got_policy == (True, _cedar(policy_ref)), f"endpoint policy {got_policy!r}"

    # Child before parent: an update dropping the endpoint removes it while its group answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(policy_ref, endpoint_tag, with_endpoint=False),
                    Parameters=_params(zones, secret, first))
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "UPDATE_COMPLETE", (
        f"endpoint-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: ec2.describe_verified_access_endpoints(
        VerifiedAccessEndpointIds=[ep_id]), timeout_s=300.0)
    ep_gone = ("InvalidVerifiedAccessEndpointId.NotFound",
               f"VerifiedAccessEndpoint {ep_id} does not exist")
    expect_error(lambda: ec2.describe_verified_access_endpoints(
        VerifiedAccessEndpointIds=[ep_id]), *ep_gone)
    groups = ec2.describe_verified_access_groups(
        VerifiedAccessGroupIds=[group_id])["VerifiedAccessGroups"]
    assert [g["VerifiedAccessGroupId"] for g in groups] == [group_id], (
        f"the endpoint's group no longer answers after the child was dropped: {groups!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: ec2.describe_verified_access_groups(
        VerifiedAccessGroupIds=[group_id]), timeout_s=300.0)
    group_gone = ("InvalidVerifiedAccessGroupId.NotFound",
                  f"VerifiedAccessGroup {group_id} does not exist")
    expect_error(lambda: ec2.describe_verified_access_groups(
        VerifiedAccessGroupIds=[group_id]), *group_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
