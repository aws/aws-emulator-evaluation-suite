"""deploy-core-network-endpoint-reads-back-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-core-network-endpoint-reads-back-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53globalresolver"]

# ---- CloudFormation helpers ----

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


# ---- Check-specific: the core network, the template, then run(). ----

# The Global Resolver control plane, and so every stack declaring its types, is served from
# US East (Ohio) only.
_GR_REGION = "us-east-2"
_GR_HOST = "https://route53globalresolver.us-east-2.api.aws"
_ENDPOINT_IP = {"Ipv4Address": "10.53.0.53", "DnsLabel": "cne-resolver", "RegionScope": "ALL"}


def _resolver_client(ctx):
    return ctx.client("route53globalresolver", region=_GR_REGION,
                      endpoint_url=ctx.service_url(_GR_HOST))


def _poll(read, done, what, timeout_s=900.0):
    """Read first, then back off from 2 s to 10 s, until ``done(value)``; raise naming ``what``."""
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _core_state(nm, core_id):
    try:
        return nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _drop_core_network(nm, gr, core_id, core_arn):
    """Once no core network endpoint still uses it, delete the core network and wait it out."""
    if _core_state(nm, core_id) == "ABSENT":
        return
    # An endpoint deletes in the background for minutes; its core network must outlive it.
    _poll(lambda: [e["id"] for e in paginate(gr, "list_core_network_endpoints",
                                             "coreNetworkEndpoints")
                   if e["coreNetworkArn"] == core_arn],
          lambda users: not users, "no endpoint on the core network", timeout_s=1200.0)
    nm.delete_core_network(CoreNetworkId=core_id)
    _poll(lambda: _core_state(nm, core_id), lambda s: s == "ABSENT", "core network removal")


def _drop_global_network(nm, gn_id):
    """Delete the global network once nothing inside it remains; raise if it never goes."""
    def gone():
        found = nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"]
        return not found or found[0]["State"] == "DELETING"

    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(gone, bool, "global network removal", timeout_s=300.0)


def _core_network_with_edges(ctx, nm, gr, regions):
    """A global network holding a core network whose LIVE policy places an edge in each Region."""
    label = ctx.unique_name("sim2real-cfngr-cn-")
    tag = [{"Key": "sim2real", "Value": label}]
    gn_id = nm.create_global_network(Description=label, Tags=tag)["GlobalNetwork"][
        "GlobalNetworkId"]
    ctx.on_cleanup(lambda: _drop_global_network(nm, gn_id))
    core = nm.create_core_network(GlobalNetworkId=gn_id, Description=label, Tags=tag)
    core_id = core["CoreNetwork"]["CoreNetworkId"]
    core_arn = core["CoreNetwork"]["CoreNetworkArn"]
    ctx.on_cleanup(lambda: _drop_core_network(nm, gr, core_id, core_arn))
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", core_id), (
        f"core network id shape: {len(core_id)} chars"
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:networkmanager::{ctx.account}:core-network/"
                        rf"{re.escape(core_id)}", core_arn), (
        "core network ARN does not match arn:<partition>:networkmanager::<account>:"
        "core-network/<id>"
    )
    _poll(lambda: _core_state(nm, core_id), lambda s: s == "AVAILABLE", "core network AVAILABLE")

    policy = {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64512-64520"],
            "edge-locations": [{"location": r} for r in regions],
        },
        "segments": [{"name": "resolvers", "require-attachment-acceptance": False}],
    }
    version = nm.put_core_network_policy(
        CoreNetworkId=core_id, PolicyDocument=json.dumps(policy)
    )["CoreNetworkPolicy"]["PolicyVersionId"]

    def change_set_state():
        return nm.get_core_network_policy(
            CoreNetworkId=core_id, PolicyVersionId=version)["CoreNetworkPolicy"]["ChangeSetState"]

    state = _poll(change_set_state, lambda s: s in ("READY_TO_EXECUTE", "FAILED_GENERATION"),
                  "policy change set generated")
    assert state == "READY_TO_EXECUTE", f"core network policy change set is {state!r}"
    nm.execute_core_network_change_set(CoreNetworkId=core_id, PolicyVersionId=version)
    state = _poll(change_set_state,
                  lambda s: s in ("EXECUTION_SUCCEEDED", "OUT_OF_DATE", "FAILED_GENERATION"),
                  "policy change set executed", timeout_s=1200.0)
    assert state == "EXECUTION_SUCCEEDED", f"core network policy execution ended {state!r}"
    described = _poll(lambda: nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"],
                      lambda c: c["State"] == "AVAILABLE"
                      and sorted(e["EdgeLocation"] for e in c.get("Edges", [])) == regions,
                      "core network edges in every Region", timeout_s=1200.0)
    assert described["CoreNetworkArn"] == core_arn, (
        f"GetCoreNetwork ARN {described['CoreNetworkArn']!r}, created as {core_arn!r}"
    )
    return gn_id, core_id, core_arn


def _template(resolver_name, endpoint_name, with_endpoint=True):
    resources = {"Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
        "Name": resolver_name,
        "Description": "resolver behind a core network endpoint",
        "Regions": {"Ref": "ResolverRegions"},
        "PublicIpStatus": "DISABLED_RELEASED",
        "Tags": [{"Key": "sim2real-resolver", "Value": resolver_name}],
    }}}
    outputs = {
        "ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}},
        "ResolverArn": {"Value": {"Fn::GetAtt": ["Resolver", "Arn"]}},
    }
    if with_endpoint:
        resources["Endpoint"] = {
            "Type": "AWS::Route53GlobalResolver::CoreNetworkEndpoint", "Properties": {
                "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
                "CoreNetworkArn": {"Ref": "CoreNetworkArn"},
                "Name": endpoint_name,
                "IpAddresses": [_ENDPOINT_IP],
                "Tags": [{"Key": "sim2real-endpoint", "Value": endpoint_name}],
            }}
        outputs.update({
            "EndpointRef": {"Value": {"Ref": "Endpoint"}},
            "EndpointArn": {"Value": {"Fn::GetAtt": ["Endpoint", "Arn"]}},
            "EndpointStatus": {"Value": {"Fn::GetAtt": ["Endpoint", "Status"]}},
            "EndpointRegions": {"Value": {"Fn::Join": [
                ",", {"Fn::GetAtt": ["Endpoint", "AvailableRegions"]}]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"CoreNetworkArn": {"Type": "String"},
                       "ResolverRegions": {"Type": "CommaDelimitedList"}},
        "Resources": resources,
        "Outputs": outputs,
    })


def _stack_tags(stack, stack_id, logical_id):
    """The stack tag plus the aws:cloudformation tags CloudFormation puts on each resource."""
    return {"sim2real": stack, "aws:cloudformation:stack-name": stack,
            "aws:cloudformation:stack-id": stack_id,
            "aws:cloudformation:logical-id": logical_id}


def _expect_absent(read, kind, ident):
    """Assert ``read()`` is refused ResourceNotFoundException naming ``kind``, the id masked.

    The run-specific id is replaced by ``<id>`` so the rest of the message is compared whole.
    """
    try:
        result = read()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), err.get("Message", "").replace(ident, "<id>"))
        want = ("ResourceNotFoundException", f"[GR-ERR00309] No {kind} found with the ID: <id>")
        assert got == want, f"reading the removed {kind}: expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"the removed {kind} still reads: {sorted(result)!r}")


def _assert_gr_ids(account, kind, ident, arn):
    """A Global Resolver id has the modeled form and its ARN is the documented one for ``kind``."""
    assert re.fullmatch(r"[-.a-zA-Z0-9]{1,64}", ident), f"{kind} id shape {len(ident)} chars"
    want = rf"arn:aws[a-z-]*:route53globalresolver::{account}:{kind}/{re.escape(ident)}"
    assert re.fullmatch(want, arn), (
        f"{kind} ARN does not match arn:<partition>:route53globalresolver::<account>:{kind}/<id>"
    )


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Global Resolver and its Cloud WAN core network endpoint read back through the
    service with every templated property, Ref and GetAtt; an update dropping the endpoint
    removes only it, and deleting the stack removes the resolver.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53globalresolver-corenetworkendpoint.html
    Reference: https://docs.aws.amazon.com/route53globalresolver/1.0/userguide/core-network-endpoints.html
    """
    nm = ctx.client("networkmanager")
    cf = ctx.client("cloudformation", region=_GR_REGION)
    gr = _resolver_client(ctx)
    second = next(r for r in (ctx.region, "us-east-1") if r != _GR_REGION)
    regions = sorted({_GR_REGION, second})
    assert len(regions) == 2, f"a core network endpoint needs two Regions, got {regions!r}"

    gn_id, core_id, core_arn = _core_network_with_edges(ctx, nm, gr, regions)

    stack = ctx.unique_name("sim2real-cfngr-cne-")
    resolver_name = ctx.unique_name("sim2real-cfngr-res-")
    endpoint_name = ctx.unique_name("sim2real-cfngr-ep-")
    params = [{"ParameterKey": "CoreNetworkArn", "ParameterValue": core_arn},
              {"ParameterKey": "ResolverRegions", "ParameterValue": ",".join(regions)}]
    stack_id = create_stack(ctx, cf, stack, _template(resolver_name, endpoint_name),
                            Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    endpoint_id, resolver_id = out["EndpointRef"], out["ResolverId"]
    _assert_gr_ids(ctx.account, "core-network-endpoint", endpoint_id, out["EndpointArn"])
    _assert_gr_ids(ctx.account, "global-resolver", resolver_id, out["ResolverArn"])

    # Ref against an independent, paginated list, never only a read keyed by the Ref.
    listed = until(lambda: [e for e in paginate(gr, "list_core_network_endpoints",
                                                "coreNetworkEndpoints")
                            if e["id"] == endpoint_id], bool)
    assert [(e["id"], e["arn"]) for e in listed] == [(endpoint_id, out["EndpointArn"])], (
        f"ListCoreNetworkEndpoints rows for the Ref: {listed!r}"
    )

    endpoint = gr.get_core_network_endpoint(coreNetworkEndpointId=endpoint_id)
    ips = [{k: ip.get(k) for k in ("ipv4Address", "dnsLabel", "regionScope")}
           for ip in endpoint["ipAddresses"]]
    got = {
        "id": endpoint["id"], "arn": endpoint["arn"], "name": endpoint.get("name"),
        "globalResolverId": endpoint["globalResolverId"],
        "coreNetworkArn": endpoint["coreNetworkArn"], "ipAddresses": ips,
        "status": endpoint["status"], "availableRegions": sorted(endpoint["availableRegions"]),
    }
    want = {
        "id": endpoint_id, "arn": out["EndpointArn"], "name": endpoint_name,
        "globalResolverId": resolver_id, "coreNetworkArn": core_arn,
        "ipAddresses": [{"ipv4Address": _ENDPOINT_IP["Ipv4Address"],
                         "dnsLabel": _ENDPOINT_IP["DnsLabel"], "regionScope": "ALL"}],
        "status": out["EndpointStatus"], "availableRegions": regions,
    }
    assert got == want, f"GetCoreNetworkEndpoint {got!r}, expected {want!r}"
    assert sorted(out["EndpointRegions"].split(",")) == regions, (
        f"GetAtt AvailableRegions {out['EndpointRegions']!r}, expected {regions!r}"
    )
    endpoint_tags = gr.list_tags_for_resource(resourceArn=endpoint["arn"])["tags"]
    assert endpoint_tags == {**_stack_tags(stack, stack_id, "Endpoint"),
                             "sim2real-endpoint": endpoint_name}, (
        f"endpoint tags {endpoint_tags!r}"
    )

    resolver = gr.get_global_resolver(globalResolverId=resolver_id)
    got = {k: resolver.get(k) for k in ("id", "arn", "name", "description", "publicIpStatus")}
    got["regions"] = sorted(resolver["regions"])
    want = {"id": resolver_id, "arn": out["ResolverArn"], "name": resolver_name,
            "description": "resolver behind a core network endpoint",
            "publicIpStatus": "DISABLED_RELEASED", "regions": regions}
    assert got == want, f"GetGlobalResolver {got!r}, expected {want!r}"
    resolver_tags = gr.list_tags_for_resource(resourceArn=resolver["arn"])["tags"]
    assert resolver_tags == {**_stack_tags(stack, stack_id, "Resolver"),
                             "sim2real-resolver": resolver_name}, (
        f"resolver tags {resolver_tags!r}"
    )

    # Child before parent: dropping the endpoint removes it while the same resolver still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(resolver_name, endpoint_name,
                                                               with_endpoint=False),
                    Parameters=params)
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "UPDATE_COMPLETE", f"endpoint-removing update ended {status!r}"
    _expect_absent(lambda: gr.get_core_network_endpoint(coreNetworkEndpointId=endpoint_id),
                   "CoreNetworkEndpoint", endpoint_id)
    still = gr.get_global_resolver(globalResolverId=resolver_id)
    assert (still["id"], still["createdAt"]) == (resolver_id, resolver["createdAt"]), (
        f"after dropping the endpoint the resolver reads {still['id']!r} {still['createdAt']!r}"
    )

    delete_stack(cf, stack_id)
    _expect_absent(lambda: gr.get_global_resolver(globalResolverId=resolver_id),
                   "GlobalResolver", resolver_id)
    remaining = [e["id"] for e in paginate(gr, "list_core_network_endpoints",
                                           "coreNetworkEndpoints") if e["id"] == endpoint_id]
    assert remaining == [], f"the deleted endpoint is still listed: {remaining!r}"

    # Core network deletion takes minutes once its last endpoint is gone; it is torn down in-band.
    _drop_core_network(nm, gr, core_id, core_arn)
    _drop_global_network(nm, gn_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
