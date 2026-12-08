"""deploy-outposts-outpost-round-trip-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-outposts-outpost-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "outposts"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline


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


# ---- Check-specific: the template, then run(). ----

_OUTPOST_ARN = re.compile(r"^arn:(?P<partition>[a-z-]+):outposts:(?P<region>[a-z0-9-]+):"
                          r"(?P<account>\d{12}):outpost/(?P<id>op-[0-9a-f]{17})$")
_AZ_ID = re.compile(r"^[a-z]+\d-az\d+$")
_SITE_ID = re.compile(r"^os-[0-9a-f]{17}$")


def _expect_refusal(fn, want):
    """Assert ``fn()`` is refused with exactly ``want``, a ``(code, message)`` pair."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == want, f"expected {want!r}, got {got!r}"
        return
    raise AssertionError(f"expected {want[0]} but the call succeeded: {result!r}")
_ADDRESS = {
    "ContactName": "Jane Doe",
    "ContactPhoneNumber": "+61255500000",
    "AddressLine1": "123 Any Street",
    "City": "Seattle",
    "StateOrRegion": "WA",
    "PostalCode": "98101",
    "CountryCode": "US",
}


def _template(site_name, outpost_name, outpost_desc, rack_label, with_outpost=True):
    """A Site and, optionally, an Outpost on it in the Region's first Availability Zone."""
    resources = {"Site": {"Type": "AWS::Outposts::Site", "Properties": {
        "Name": site_name,
        "Description": "Site holding one rack Outpost declared by its stack",
        # The Site's read handler reads both addresses, so GetAtt needs them.
        "OperatingAddress": dict(_ADDRESS),
        "ShippingAddress": dict(_ADDRESS),
        "Tags": [{"Key": "sim2real-site", "Value": site_name}],
    }}}
    outputs = {
        "SiteRef": {"Value": {"Ref": "Site"}},
        "SiteIdAtt": {"Value": {"Fn::GetAtt": ["Site", "SiteId"]}},
        "SiteArnAtt": {"Value": {"Fn::GetAtt": ["Site", "SiteArn"]}},
        "FirstZone": {"Value": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}},
    }
    if with_outpost:
        resources["Rack"] = {"Type": "AWS::Outposts::Outpost", "Properties": {
            "Name": outpost_name,
            "Description": outpost_desc,
            "SiteId": {"Fn::GetAtt": ["Site", "SiteId"]},
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            "SupportedHardwareType": "RACK",
            "Tags": [{"Key": "rack-label", "Value": rack_label}],
        }}
        outputs.update({
            "RackRef": {"Value": {"Ref": "Rack"}},
            "RackIdAtt": {"Value": {"Fn::GetAtt": ["Rack", "OutpostId"]}},
            "RackArnAtt": {"Value": {"Fn::GetAtt": ["Rack", "OutpostArn"]}},
            "RackOwnerAtt": {"Value": {"Fn::GetAtt": ["Rack", "OwnerId"]}},
            "RackSiteArnAtt": {"Value": {"Fn::GetAtt": ["Rack", "SiteArn"]}},
            "RackStatusAtt": {"Value": {"Fn::GetAtt": ["Rack", "LifeCycleStatus"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _listed_by_name(outposts, name):
    """Every ListOutposts entry named ``name``, across all pages."""
    return [o for o in paginate(outposts, "list_outposts", "Outposts") if o.get("Name") == name]


def _failures(events):
    """``(logical id, status, reason)`` of every failed row, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in events if e["ResourceStatus"].endswith("_FAILED")]


def _view(outpost):
    """The Outpost fields a template sets or a stack reports, without the zone id."""
    keys = ("OutpostId", "OutpostArn", "OwnerId", "Name", "Description", "SiteId", "SiteArn",
            "AvailabilityZone", "LifeCycleStatus", "SupportedHardwareType", "Tags")
    return {k: outpost.get(k) for k in keys}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's Outpost reads back through Outposts with its properties, Ref and GetAtts.

    An update renames it in place; dropping it leaves the Site answering while the Outpost is
    gone, and deleting the stack removes the Site.
    """
    cf = ctx.client("cloudformation")
    outposts = ctx.client("outposts")
    stack = ctx.unique_name("sim2real-cfnop-rt-")
    site_name = ctx.unique_name("sim2real-cfnop-rt-site-")
    rack_name = ctx.unique_name("sim2real-cfnop-rt-rack-")
    renamed = ctx.unique_name("sim2real-cfnop-rt-renamed-")

    stack_id = create_stack(
        ctx, cf, stack, _template(site_name, rack_name, "first rack description", "alpha"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    rack_id = out["RackIdAtt"]
    site_id = out["SiteIdAtt"]
    assert _SITE_ID.match(site_id), f"GetAtt SiteId {site_id!r} is not os-<17 hex>"
    site_arn = f"arn:{partition}:outposts:{ctx.region}:{ctx.account}:site/{site_id}"
    assert out["SiteArnAtt"] == site_arn, (
        f"GetAtt SiteArn {out['SiteArnAtt']!r} is not the ARN of GetAtt SiteId, {site_arn!r}"
    )
    rack_arn = f"arn:{partition}:outposts:{ctx.region}:{ctx.account}:outpost/{rack_id}"
    m = _OUTPOST_ARN.match(out["RackArnAtt"])
    assert m is not None and m["id"] == rack_id, (
        f"GetAtt OutpostArn {out['RackArnAtt']!r} is not the ARN of GetAtt OutpostId {rack_id!r}"
    )
    assert out["RackArnAtt"] == rack_arn, f"GetAtt OutpostArn {out['RackArnAtt']!r} != {rack_arn!r}"
    # Ref is the type's primary identifier, the Outpost ARN.
    assert out["RackRef"] == rack_arn, f"Ref {out['RackRef']!r}, expected the ARN {rack_arn!r}"

    # Ref against an independent, paginated list by the declared name.
    listed = until(lambda: _listed_by_name(outposts, rack_name), bool)
    assert [o["OutpostArn"] for o in listed] == [rack_arn], (
        f"ListOutposts by name found {[o.get('OutpostArn') for o in listed]!r}, want [Ref]"
    )

    site = outposts.get_site(SiteId=out["SiteIdAtt"])["Site"]
    assert (site["Name"], site["SiteArn"]) == (site_name, out["SiteArnAtt"]), (
        f"GetSite reads name {site['Name']!r} arn {site['SiteArn']!r}, stack said "
        f"{out['SiteArnAtt']!r}"
    )

    got = outposts.get_outpost(OutpostId=rack_id)["Outpost"]
    want = {
        "OutpostId": rack_id, "OutpostArn": rack_arn, "OwnerId": ctx.account,
        "Name": rack_name, "Description": "first rack description",
        "SiteId": out["SiteIdAtt"], "SiteArn": out["SiteArnAtt"],
        "AvailabilityZone": out["FirstZone"], "LifeCycleStatus": out["RackStatusAtt"],
        "SupportedHardwareType": "RACK", "Tags": {"rack-label": "alpha", "sim2real": stack},
    }
    assert _view(got) == want, f"GetOutpost reads {_view(got)!r}, expected {want!r}"
    assert (out["RackOwnerAtt"], out["RackSiteArnAtt"]) == (ctx.account, site["SiteArn"]), (
        f"GetAtt OwnerId/SiteArn {(out['RackOwnerAtt'], out['RackSiteArnAtt'])!r} disagree with "
        f"the account and GetSite's SiteArn"
    )
    assert _AZ_ID.match(got.get("AvailabilityZoneId") or ""), (
        f"AvailabilityZoneId {got.get('AvailabilityZoneId')!r} is not a zone id"
    )
    tagged = outposts.list_tags_for_resource(ResourceArn=rack_arn)["Tags"]
    assert tagged == {"rack-label": "alpha", "sim2real": stack}, f"Outpost tags {tagged!r}"

    # An in-place update of Name, Description and a tag keeps the same Outpost.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        site_name, renamed, "second rack description", "beta"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert (after["RackRef"], after["RackIdAtt"]) == (rack_arn, rack_id), (
        f"the update replaced the Outpost: Ref {after['RackRef']!r} id {after['RackIdAtt']!r}"
    )
    updated = until(
        lambda: outposts.get_outpost(OutpostId=rack_id)["Outpost"],
        lambda o: o.get("Name") == renamed and o.get("Tags", {}).get("rack-label") == "beta",
    )
    want_updated = dict(want, Name=renamed, Description="second rack description",
                        Tags={"rack-label": "beta", "sim2real": stack})
    assert _view(updated) == want_updated, (
        f"after the update GetOutpost reads {_view(updated)!r}, expected {want_updated!r}"
    )
    assert _listed_by_name(outposts, rack_name) == [], "the old name still lists after the rename"

    # Child before parent: dropping the Outpost deletes it while the Site still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        site_name, renamed, "second rack description", "beta", with_outpost=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"Outpost-dropping update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    until_raises(lambda: outposts.get_outpost(OutpostId=rack_id))
    _expect_refusal(lambda: outposts.get_outpost(OutpostId=rack_id),
                    ("NotFoundException", f"outpostId={rack_id}"))
    # A mutation on the dead id names the Outpost by its ARN.
    _expect_refusal(lambda: outposts.update_outpost(OutpostId=rack_id, Description="after delete"),
                    ("NotFoundException", f"outpostId={rack_arn}"))
    site_after = outposts.get_site(SiteId=out["SiteIdAtt"])["Site"]
    assert site_after["SiteArn"] == out["SiteArnAtt"], (
        f"the Site no longer answers after its Outpost was dropped: {site_after!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: outposts.get_site(SiteId=out["SiteIdAtt"]))
    _expect_refusal(lambda: outposts.get_site(SiteId=out["SiteIdAtt"]),
                    ("NotFoundException", f"siteId={out['SiteIdAtt']}"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
