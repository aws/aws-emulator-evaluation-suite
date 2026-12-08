"""deploy-cfn-segment-definition-matches-profiles-reads-back-and-deletes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-segment-definition-matches-profiles-reads-back-and-deletes"
GROUP = "deploy"
SERVICES = ["cloudformation", "customer-profiles"]


# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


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


# ---- Check-specific: the template, then run(). ----

def _groups(first_name):
    return {"Include": "ALL", "Groups": [{"Type": "ALL", "Dimensions": [
        {"ProfileAttributes": {"FirstName": {
            "DimensionType": "INCLUSIVE", "Values": [first_name]}}},
    ]}]}


def _template(domain, segment, first_name, tag_value, with_segment=True):
    resources = {"Domain": {"Type": "AWS::CustomerProfiles::Domain", "Properties": {
        "DomainName": domain,
        "DefaultExpirationDays": 30,
    }}}
    outputs = {"DomainRef": {"Value": {"Ref": "Domain"}}}
    if with_segment:
        resources["Segment"] = {"Type": "AWS::CustomerProfiles::SegmentDefinition", "Properties": {
            "DomainName": {"Ref": "Domain"},
            "SegmentDefinitionName": segment,
            "DisplayName": "first-name cohort",
            "Description": "cohort of one first name",
            "SegmentGroups": _groups(first_name),
            "Tags": [{"Key": "sim2real-segment", "Value": tag_value}],
        }}
        outputs["SegmentRef"] = {"Value": {"Ref": "Segment"}}
        outputs["SegmentArn"] = {"Value": {"Fn::GetAtt": ["Segment", "SegmentDefinitionArn"]}}
        outputs["SegmentType"] = {"Value": {"Fn::GetAtt": ["Segment", "SegmentType"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_segments(profiles, domain):
    names, token = [], None
    while True:
        kw = {"DomainName": domain, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = profiles.list_segment_definitions(**kw)
        names += [item["SegmentDefinitionName"] for item in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return names


def _membership(profiles, domain, segment, ids):
    rows = profiles.get_segment_membership(
        DomainName=domain, SegmentDefinitionName=segment, ProfileIds=ids
    ).get("Profiles", [])
    return {row["ProfileId"]: row.get("QueryResult") for row in rows}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation segment definition reads back via Customer Profiles and selects profiles.

    Membership holds the profile its group matches, not the other; a tag update keeps it in place,
    dropping it removes the segment while the domain answers, and deleting the stack removes both.
    """
    cf = ctx.client("cloudformation")
    profiles = ctx.client("customer-profiles")
    stack = ctx.unique_name("sim2real-cfncp-sd-")
    domain = ctx.unique_name("sim2real-cfncp-sd-d-")
    segment = ctx.unique_name("sim2real-cohort-")
    wanted = ctx.unique_name("Avery")

    stack_id = create_stack(ctx, cf, stack, _template(domain, segment, wanted, "first"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = (f"arn:{partition}:profile:{ctx.region}:{ctx.account}:domains/{domain}"
           f"/segment-definitions/{segment}")
    # A new domain also lists its own default segments, so only this segment's rows are compared.
    listed = until(lambda: _listed_segments(profiles, domain), lambda names: segment in names)
    assert listed.count(segment) == 1, f"ListSegmentDefinitions in the domain: {listed!r}"
    assert out["SegmentRef"] == f"{domain}|{segment}", f"segment Ref {out['SegmentRef']!r}"

    got = profiles.get_segment_definition(DomainName=domain, SegmentDefinitionName=segment)
    assert (out["SegmentArn"], got["SegmentDefinitionArn"]) == (arn, arn), (
        f"GetAtt arn {out['SegmentArn']!r}, service arn {got['SegmentDefinitionArn']!r}, "
        f"expected {arn!r}"
    )
    assert (out["SegmentType"], got.get("SegmentType")) == ("CLASSIC", "CLASSIC"), (
        f"GetAtt SegmentType {out['SegmentType']!r}, service {got.get('SegmentType')!r}"
    )
    seen = {k: got.get(k) for k in ("SegmentDefinitionName", "DisplayName", "Description")}
    assert seen == {"SegmentDefinitionName": segment, "DisplayName": "first-name cohort",
                    "Description": "cohort of one first name"}, f"segment read {seen!r}"
    group = got["SegmentGroups"]["Groups"][0]
    dims = [{k: v for k, v in d["ProfileAttributes"].items() if v is not None}
            for d in group["Dimensions"]]
    assert (got["SegmentGroups"]["Include"], group["Type"], dims) == (
        "ALL", "ALL", [{"FirstName": {"DimensionType": "INCLUSIVE", "Values": [wanted]}}]
    ), f"segment groups read {got['SegmentGroups']!r}"
    tag_map = {k: v for k, v in got.get("Tags", {}).items() if not k.startswith("aws:")}
    assert tag_map == {"sim2real": stack, "sim2real-segment": "first"}, (
        f"segment tags {got.get('Tags')!r}"
    )

    # The segment's use: membership holds the profile its group matches and not the other.
    inside = profiles.create_profile(DomainName=domain, FirstName=wanted)["ProfileId"]
    other = ctx.unique_name("Avery")
    outside = profiles.create_profile(DomainName=domain, FirstName=other)["ProfileId"]
    want_rows = {inside: "PRESENT", outside: "ABSENT"}
    rows = until(lambda: _membership(profiles, domain, segment, [inside, outside]),
                 lambda r: r == want_rows, timeout_s=180.0)
    assert rows == want_rows, f"segment membership {rows!r}"

    # A tag change is the update this type applies in place: same segment, new tag value.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, segment, wanted, "second"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    after = until(
        lambda: profiles.get_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        lambda seg: seg.get("Tags", {}).get("sim2real-segment") == "second",
    )
    changed = {k: after.get(k) for k in ("CreatedAt", "SegmentDefinitionArn")}
    assert changed == {"CreatedAt": got["CreatedAt"], "SegmentDefinitionArn": arn}, (
        f"after the update the segment reads {changed!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, segment, wanted, "second", with_segment=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"segment-removing update ended {status!r}"
    until(lambda: _listed_segments(profiles, domain), lambda names: segment not in names)
    child_gone = (
        "ResourceNotFoundException",
        f"Segment definition {segment} is not found",
    )
    expect_error(
        lambda: profiles.get_segment_definition(DomainName=domain, SegmentDefinitionName=segment),
        *child_gone,
    )
    assert profiles.get_domain(DomainName=domain)["DomainName"] == domain, "domain gone early"

    delete_stack(cf, stack_id)
    until_raises(lambda: profiles.get_domain(DomainName=domain))
    domain_gone = (
        "ResourceNotFoundException",
        f"Domain {domain} is not found",
    )
    expect_error(
        lambda: profiles.get_domain(DomainName=domain), *domain_gone
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
