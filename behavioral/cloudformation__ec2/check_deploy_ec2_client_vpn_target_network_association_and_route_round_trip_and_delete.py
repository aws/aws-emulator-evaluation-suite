"""deploy-ec2-client-vpn-target-network-association-and-route-round-trip-and-delete."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-ec2-client-vpn-target-network-association-and-route-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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


def expect_error(fn, code, message, undo=None, ids=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``ids`` value shown as its key.

    ``ids`` maps a placeholder such as ``<subnet>`` to the run's id, so the message is fixed text.
    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for token, value in sorted((ids or {}).items(), key=lambda kv: -len(kv[1])):
            text = text.replace(value, token)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the certificate, the template, then run(). ----

_VPC_CIDR = "10.61.0.0/16"
_SUBNET_CIDR = "10.61.4.0/24"
_CLIENT_CIDR = "10.250.0.0/22"
_ROUTE_CIDR = "192.168.40.0/24"


def _self_signed_ca(common_name):
    """PEM certificate and key of a throwaway self-signed CA, minted per run with openssl."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as work:
        cert_file, key_file = os.path.join(work, "ca.crt"), os.path.join(work, "ca.key")
        proc = subprocess.run(
            ["openssl", "req", "-new", "-x509", "-sha256", "-days", "3", "-nodes",
             "-newkey", "rsa:2048", "-subj", f"/O=Example Corp/CN={common_name}",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
             "-addext", "extendedKeyUsage=serverAuth,clientAuth",
             "-keyout", key_file, "-out", cert_file],
            capture_output=True, text=True, timeout=60,
        )
        assert proc.returncode == 0, f"openssl req exited {proc.returncode}: {proc.stderr[-300:]}"
        with open(cert_file, "rb") as fh:
            cert = fh.read()
        with open(key_file, "rb") as fh:
            key = fh.read()
    return cert, key


def _delete_certificate(acm, arn):
    """Delete the imported certificate, waiting out the endpoint's release of it (bounded)."""
    delay = 2.0
    for attempt in range(8):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _template(name, cert_arn, with_route=True):
    tag = [{"Key": "sim2real-cvpn", "Value": name}]
    resources = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR, "Tags": tag}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDR,
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": tag,
        }},
        "Endpoint": {"Type": "AWS::EC2::ClientVpnEndpoint", "Properties": {
            "Description": f"{name} endpoint",
            "ClientCidrBlock": _CLIENT_CIDR,
            "ServerCertificateArn": cert_arn,
            "AuthenticationOptions": [{
                "Type": "certificate-authentication",
                "MutualAuthentication": {"ClientRootCertificateChainArn": cert_arn},
            }],
            "ConnectionLogOptions": {"Enabled": False},
            "VpcId": {"Ref": "Vpc"},
            "TagSpecifications": [{"ResourceType": "client-vpn-endpoint", "Tags": tag}],
        }},
        "Association": {"Type": "AWS::EC2::ClientVpnTargetNetworkAssociation", "Properties": {
            "ClientVpnEndpointId": {"Ref": "Endpoint"}, "SubnetId": {"Ref": "Subnet"},
        }},
    }
    outputs = {
        "EndpointRef": {"Value": {"Ref": "Endpoint"}},
        "VpcRef": {"Value": {"Ref": "Vpc"}},
        "SubnetRef": {"Value": {"Ref": "Subnet"}},
        "AssociationRef": {"Value": {"Ref": "Association"}},
        "AssociationIdAtt": {"Value": {"Fn::GetAtt": ["Association", "AssociationId"]}},
    }
    if with_route:
        resources["Route"] = {
            "Type": "AWS::EC2::ClientVpnRoute", "DependsOn": "Association",
            "Properties": {
                "ClientVpnEndpointId": {"Ref": "Endpoint"},
                "TargetVpcSubnetId": {"Ref": "Subnet"},
                "DestinationCidrBlock": _ROUTE_CIDR,
                "Description": f"{name} lab route",
            },
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _route_rows(ec2, endpoint_id):
    return sorted(
        (r.get("DestinationCidr"), r.get("TargetSubnet"), r.get("Origin"), r.get("Type"),
         r.get("Description"), r.get("Status", {}).get("Code"))
        for r in paginate(ec2, "describe_client_vpn_routes", "Routes",
                          ClientVpnEndpointId=endpoint_id)
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stacked Client VPN target network association and route read back through EC2.

    The association reaches the template's subnet and VPC, the route lands on it, an update
    dropping the route removes only the route, and deleting the stack removes the endpoint.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")
    name = ctx.unique_name("sim2real-xsvc-cvpnassoc-")

    cert, key = _self_signed_ca(f"{name}.example.com")
    cert_arn = acm.import_certificate(
        Certificate=cert, PrivateKey=key, Tags=[{"Key": "sim2real", "Value": name}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda arn=cert_arn: _delete_certificate(acm, arn))

    stack_id = create_stack(ctx, cf, name, _template(name, cert_arn))
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    endpoint_id, vpc_id, subnet_id = out["EndpointRef"], out["VpcRef"], out["SubnetRef"]

    # Ref equals an entry of the endpoint's full, paginated target-network list.
    networks = until(ctx,
        lambda: paginate(ec2, "describe_client_vpn_target_networks", "ClientVpnTargetNetworks",
                         ClientVpnEndpointId=endpoint_id),
        lambda rows: bool(rows) and all(r["Status"]["Code"] == "associated" for r in rows),
        timeout_s=900.0,
    )
    got = [(n["AssociationId"], n["TargetNetworkId"], n["VpcId"], n["ClientVpnEndpointId"],
            n["Status"]["Code"]) for n in networks]
    want = [(out["AssociationRef"], subnet_id, vpc_id, endpoint_id, "associated")]
    assert got == want, f"target networks {got!r}, expected {want!r}"
    assert out["AssociationIdAtt"] == out["AssociationRef"], (
        f"GetAtt AssociationId {out['AssociationIdAtt']!r} != Ref {out['AssociationRef']!r}"
    )

    # The association adds the VPC's own route; the templated route lands on the same subnet.
    local = (_VPC_CIDR, subnet_id, "associate", "Nat", "Default Route", "active")
    added = (_ROUTE_CIDR, subnet_id, "add-route", "Nat", f"{name} lab route", "active")
    routes = until(ctx, lambda: _route_rows(ec2, endpoint_id),
                   lambda rows: len(rows) == 2 and all(r[5] == "active" for r in rows),
                   timeout_s=300.0)
    assert routes == sorted([local, added]), (
        f"endpoint routes {routes!r}, expected {sorted([local, added])!r}"
    )

    # Child before parent: dropping the route removes only it; the association stays.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(name, cert_arn, with_route=False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"route-dropping update ended {status!r}"
    routes = until(ctx, lambda: _route_rows(ec2, endpoint_id), lambda rows: len(rows) == 1,
                   timeout_s=120.0)
    assert routes == [local], f"after dropping the route the endpoint lists {routes!r}"
    kept = [n["AssociationId"] for n in paginate(
        ec2, "describe_client_vpn_target_networks", "ClientVpnTargetNetworks",
        ClientVpnEndpointId=endpoint_id)]
    assert kept == [out["AssociationRef"]], f"after the route drop the associations are {kept!r}"
    route_gone = ("InvalidClientVpnRouteNotFound",
                  "Specified route does not exist or cannot be deleted")
    expect_error(
        lambda: ec2.delete_client_vpn_route(ClientVpnEndpointId=endpoint_id,
                                            DestinationCidrBlock=_ROUTE_CIDR,
                                            TargetVpcSubnetId=subnet_id),
        *route_gone,
    )

    delete_stack(cf, stack_id)
    gone = lambda: ec2.describe_client_vpn_target_networks(ClientVpnEndpointId=endpoint_id)  # noqa: E731
    until_raises(ctx, gone)
    endpoint_gone = ("InvalidClientVpnEndpointId.NotFound", "Endpoint <endpoint> does not exist")
    expect_error(gone, *endpoint_gone, ids={"<endpoint>": endpoint_id})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
