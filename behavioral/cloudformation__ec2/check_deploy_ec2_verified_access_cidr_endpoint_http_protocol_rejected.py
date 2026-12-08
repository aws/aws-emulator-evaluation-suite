"""deploy-ec2-verified-access-cidr-endpoint-http-protocol-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-verified-access-cidr-endpoint-http-protocol-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)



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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

_VPC_CIDR = "10.72.0.0/16"
_SUBNET_CIDRS = ("10.72.4.0/24", "10.72.5.0/24")
_ENDPOINT_CIDR = "10.72.4.0/24"
_PORTS = [{"FromPort": 3389, "ToPort": 3389}]
_IDP = "https://login.sim2real.example.org"
# Masked handler reason AWS returns for a cidr endpoint whose protocol is http.
_REJECTED = (
    "Invalid value for parameter protocol in CidrOptions "
    "(Service: Ec2, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(policy_ref, protocol):
    """A cidr endpoint behind a native-application OIDC trust provider; only Protocol varies."""
    def tagged(suffix):
        return [{"Key": "Name", "Value": {"Fn::Sub": "${AWS::StackName}-" + suffix}}]

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "FirstZone": {"Type": "String"},
            "SecondZone": {"Type": "String"},
            "OidcSecret": {"Type": "String", "NoEcho": True},
        },
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": _VPC_CIDR, "Tags": tagged("net")}},
            "First": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": _SUBNET_CIDRS[0],
                "AvailabilityZone": {"Ref": "FirstZone"}, "Tags": tagged("first")}},
            "Second": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": _SUBNET_CIDRS[1],
                "AvailabilityZone": {"Ref": "SecondZone"}, "Tags": tagged("second")}},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "VpcId": {"Ref": "Network"}, "GroupDescription": "sim2real cidr endpoint guard",
                "Tags": tagged("guard")}},
            "Idp": {"Type": "AWS::EC2::VerifiedAccessTrustProvider", "Properties": {
                "TrustProviderType": "user", "UserTrustProviderType": "oidc",
                "PolicyReferenceName": policy_ref,
                "NativeApplicationOidcOptions": {
                    "Issuer": _IDP,
                    "AuthorizationEndpoint": f"{_IDP}/auth",
                    "TokenEndpoint": f"{_IDP}/token",
                    "UserInfoEndpoint": f"{_IDP}/me",
                    "PublicSigningKeyEndpoint": f"{_IDP}/keys",
                    "ClientId": "sim2real-cidr-client",
                    "ClientSecret": {"Ref": "OidcSecret"},
                    "Scope": "openid",
                },
                "Tags": tagged("idp")}},
            "AccessInstance": {"Type": "AWS::EC2::VerifiedAccessInstance", "Properties": {
                "VerifiedAccessTrustProviderIds": [{"Ref": "Idp"}], "Tags": tagged("vai")}},
            "AccessGroup": {"Type": "AWS::EC2::VerifiedAccessGroup", "Properties": {
                "VerifiedAccessInstanceId": {"Ref": "AccessInstance"},
                "PolicyEnabled": True,
                "PolicyDocument": f"permit(principal, action, resource) when "
                                  f"{{ context.{policy_ref}.sub like \"*\" }};",
                "Tags": tagged("vag")}},
            "Target": {"Type": "AWS::EC2::VerifiedAccessEndpoint", "Properties": {
                "VerifiedAccessGroupId": {"Ref": "AccessGroup"},
                "EndpointType": "cidr", "AttachmentType": "vpc",
                "CidrOptions": {"Cidr": _ENDPOINT_CIDR, "Protocol": protocol,
                                "PortRanges": _PORTS,
                                "SubnetIds": [{"Ref": "First"}, {"Ref": "Second"}]},
                "SecurityGroupIds": [{"Ref": "Guard"}],
                "Tags": tagged("vae")}},
        },
        "Outputs": {"TargetRef": {"Value": {"Ref": "Target"}},
                    "GroupRef": {"Value": {"Ref": "AccessGroup"}}},
    })


def _zones(ec2):
    names = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(names) >= 2, f"the endpoint spans two zones; the Region offers {names!r}"
    return names[:2]


def _endpoints_of(ec2, group_id):
    return [(e["VerifiedAccessEndpointId"], e["CidrOptions"]["Protocol"], e["Status"]["Code"])
            for e in paginate(ec2, "describe_verified_access_endpoints",
                              "VerifiedAccessEndpoints", VerifiedAccessGroupId=group_id)]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replacing a CloudFormation cidr Verified Access endpoint with protocol http is refused by
    EC2 and rolled back, leaving the tcp endpoint the same template deployed as the only one.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnvae-proto-")
    policy_ref = ctx.unique_name("sim2real_proto_").replace("-", "_")
    zones = _zones(ec2)
    params = [{"ParameterKey": "FirstZone", "ParameterValue": zones[0]},
              {"ParameterKey": "SecondZone", "ParameterValue": zones[1]},
              {"ParameterKey": "OidcSecret", "ParameterValue": ctx.unique_name("sim2real-s-")}]

    # Positive control: the identical template with Protocol tcp deploys a live endpoint.
    stack_id = create_stack(ctx, cf, stack, _template(policy_ref, "tcp"), Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    good, group_id = out["TargetRef"], out["GroupRef"]
    before = until(lambda: _endpoints_of(ec2, group_id),
                   lambda rows: rows == [(good, "tcp", "active")])
    assert before == [(good, "tcp", "active")], f"control endpoint reads {before!r}"

    # Protocol is create-only, so the update asks EC2 for a replacement endpoint with http.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(policy_ref, "http"),
                    Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"http replacement ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by EC2: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Target", status="UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, stack, policy_ref)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # No http endpoint was made: the group still holds exactly the tcp endpoint, still active.
    after = until(lambda: _endpoints_of(ec2, group_id),
                  lambda rows: rows == [(good, "tcp", "active")])
    assert after == [(good, "tcp", "active")], f"after the refused replacement: {after!r}"
    assert stack_outputs(cf, stack_id)["TargetRef"] == good, "rolled-back stack lost its Ref"

    # The endpoint's delete outlasts a teardown budget, so the stack is deleted here and waited out.
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, timeout_s=1200.0)
    assert status == "DELETE_COMPLETE", (
        f"stack delete ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
