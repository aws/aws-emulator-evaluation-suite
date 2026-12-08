"""deploy-global-resolver-access-source-reads-back-updates-in-place-then-absent-after-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-global-resolver-access-source-reads-back-updates-in-place-then-absent-after-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53globalresolver"]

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


# ---- Check-specific: the template, then run(). ----

# Global Resolver resources are managed only through US East (Ohio), whatever Regions they serve;
# a resolver serves at least two Regions.
_HOME = "us-east-2"
_SERVED = ["us-east-2", "us-west-2"]
_CIDR = "198.51.100.0/28"


def _template(resolver, view, source, protocol, source_name, with_source=True):
    resources = {
        "Resolver": {"Type": "AWS::Route53GlobalResolver::GlobalResolver", "Properties": {
            "Name": resolver,
            "Description": "sim2real access source parent",
            "Regions": _SERVED,
            # A view needs public IPs or a core network endpoint; the allowlist below admits only a
            # documentation range, so no client can query the resolver.
            "PublicIpStatus": "ENABLED_RESERVED",
        }},
        "View": {"Type": "AWS::Route53GlobalResolver::DnsView", "Properties": {
            "GlobalResolverId": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]},
            "Name": view,
        }},
    }
    outputs = {
        "ViewId": {"Value": {"Fn::GetAtt": ["View", "DnsViewId"]}},
        "ResolverId": {"Value": {"Fn::GetAtt": ["Resolver", "GlobalResolverId"]}},
    }
    if with_source:
        resources["Source"] = {"Type": "AWS::Route53GlobalResolver::AccessSource", "Properties": {
            "DnsViewId": {"Fn::GetAtt": ["View", "DnsViewId"]},
            "Cidr": _CIDR,
            "IpAddressType": "IPV4",
            "Protocol": protocol,
            "Name": source_name,
            "Tags": [{"Key": "sim2real-source", "Value": source}],
        }}
        outputs.update({
            "SourceRef": {"Value": {"Ref": "Source"}},
            "SourceId": {"Value": {"Fn::GetAtt": ["Source", "AccessSourceId"]}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Source", "Arn"]}},
            "SourceStatus": {"Value": {"Fn::GetAtt": ["Source", "Status"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


_ID = re.compile(r"[-.a-zA-Z0-9]{1,64}")  # the model's ResourceId
_STATUSES = {"CREATING", "OPERATIONAL", "UPDATING", "DELETING"}  # the model's CRResourceStatus


def _expect_missing(fn, kind, ident):
    """Assert ``fn()`` is refused as a missing ``kind``; the message is graded with its id masked."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(ident, "<id>"))
        want = ("ResourceNotFoundException", f"[GR-ERR00309] No {kind} found with the ID: <id>")
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected the {kind} to be gone but it answered: {result!r}")


def _id_shape(ident, logical, arn, head, kind):
    """None when ``ident`` is a ResourceId, not its logical id, and ends the ARN ``head kind/id``.

    Otherwise the id's length and the ARN's fields with the account and id left out.
    """
    if isinstance(ident, str) and _ID.fullmatch(ident) and ident != logical and (
            arn == f"{head}{kind}/{ident}"):
        return None
    fields = arn.split(":")
    return (logical, len(str(ident)), fields[:4], fields[-1].split("/")[0])


def _failures(cf, stack_id):
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _listed_sources(gr, view_id):
    return [s for s in paginate(gr, "list_access_sources", "accessSources")
            if s.get("dnsViewId") == view_id]


def _source_view(src):
    keys = ("id", "arn", "dnsViewId", "cidr", "ipAddressType", "protocol", "name")
    return {k: src.get(k) for k in keys}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Global Resolver access source reads back through the service, then is removed.

    Properties, tags, Ref and GetAtt match GetAccessSource and ListAccessSources; a protocol change
    keeps the same source; dropping it and then deleting the stack leave nothing to read.
    """
    cf = ctx.client("cloudformation", region=_HOME)
    gr = ctx.client("route53globalresolver", region=_HOME)
    stack = ctx.unique_name("sim2real-xsvc-grstk-")
    resolver = ctx.unique_name("sim2real-xsvc-grr-")
    view = ctx.unique_name("sim2real-xsvc-grv-")
    source = ctx.unique_name("sim2real-xsvc-gra-")

    stack_id = create_stack(ctx, cf, stack, _template(resolver, view, source, "DO53", source))
    status = wait_stack(cf, stack_id, timeout_s=1200.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    # Global Resolver ARNs carry no Region.
    arn_head = f"arn:{partition}:route53globalresolver::{ctx.account}:"
    assert out["SourceRef"] == out["SourceId"], (
        f"Ref {out['SourceRef']!r} differs from GetAtt AccessSourceId {out['SourceId']!r}"
    )
    shapes = [
        _id_shape(out["SourceRef"], "Source", out["SourceArn"], arn_head, "access-source"),
        _id_shape(out["ViewId"], "View", gr.get_dns_view(dnsViewId=out["ViewId"])["arn"],
                  arn_head, "dns-view"),
        _id_shape(out["ResolverId"], "Resolver",
                  gr.get_global_resolver(globalResolverId=out["ResolverId"])["arn"],
                  arn_head, "global-resolver"),
    ]
    assert shapes == [None, None, None], (
        f"ids not ResourceIds ending arn:<partition>:route53globalresolver::<account>:<type>/<id>:"
        f" {shapes!r}"
    )

    # Ref against an independent paginated list scoped to the stack's own DNS view.
    listed = until(lambda: _listed_sources(gr, out["ViewId"]), bool)
    assert [s.get("id") for s in listed] == [out["SourceRef"]], (
        f"ListAccessSources for the view returned ids {[s.get('id') for s in listed]!r}"
    )
    got = until(lambda: gr.get_access_source(accessSourceId=out["SourceRef"]),
                lambda r: r.get("status") == "OPERATIONAL", timeout_s=600.0)
    want = {
        "id": out["SourceRef"], "arn": out["SourceArn"], "dnsViewId": out["ViewId"],
        "cidr": _CIDR, "ipAddressType": "IPV4", "protocol": "DO53", "name": source,
    }
    assert _source_view(got) == want, f"GetAccessSource {_source_view(got)!r}, expected {want!r}"
    assert out["SourceStatus"] in _STATUSES, f"GetAtt Status {out['SourceStatus']!r}"
    tag_rows = gr.list_tags_for_resource(resourceArn=got["arn"]).get("tags", {})
    want_tags = {
        "sim2real": stack, "sim2real-source": source,
        "aws:cloudformation:logical-id": "Source", "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:stack-id": stack_id,
    }
    assert tag_rows == want_tags, f"tags {tag_rows!r}, expected {want_tags!r}"

    # Protocol and Name update in place: the same id answers with the new values.
    renamed = source.replace("-gra-", "-grd-")
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver, view, source, "DOT", renamed))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"protocol update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    after = until(lambda: gr.get_access_source(accessSourceId=out["SourceRef"]),
                  lambda r: r.get("protocol") == "DOT" and r.get("status") == "OPERATIONAL",
                  timeout_s=600.0)
    want_after = dict(want, protocol="DOT", name=renamed)
    assert _source_view(after) == want_after, (
        f"after the update GetAccessSource {_source_view(after)!r}, expected {want_after!r}"
    )
    assert after["createdAt"] == got["createdAt"], (
        f"createdAt moved from {got['createdAt']!r} to {after['createdAt']!r}: source replaced"
    )

    # Child before parent: an update drops only the source; its read is NotFound, the view answers.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(resolver, view, source, "DOT", renamed, False))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"source-removing update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    until_raises(lambda: gr.get_access_source(accessSourceId=out["SourceRef"]), timeout_s=300.0)
    _expect_missing(lambda: gr.get_access_source(accessSourceId=out["SourceRef"]),
                    "AccessSource", out["SourceRef"])
    view_read = gr.get_dns_view(dnsViewId=out["ViewId"])
    assert view_read.get("id") == out["ViewId"], f"the parent view reads {view_read.get('id')!r}"
    left = until(lambda: _listed_sources(gr, out["ViewId"]), lambda r: r == [])
    assert left == [], f"the view still lists sources {[s.get('id') for s in left]!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: gr.get_dns_view(dnsViewId=out["ViewId"]), timeout_s=300.0)
    _expect_missing(lambda: gr.get_dns_view(dnsViewId=out["ViewId"]), "DnsView", out["ViewId"])
    until_raises(lambda: gr.get_global_resolver(globalResolverId=out["ResolverId"]),
                 timeout_s=600.0)
    _expect_missing(lambda: gr.get_global_resolver(globalResolverId=out["ResolverId"]),
                    "GlobalResolver", out["ResolverId"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
