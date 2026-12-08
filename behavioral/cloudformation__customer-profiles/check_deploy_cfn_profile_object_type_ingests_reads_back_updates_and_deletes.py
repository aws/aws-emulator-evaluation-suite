"""deploy-cfn-profile-object-type-ingests-reads-back-updates-and-deletes."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-profile-object-type-ingests-reads-back-updates-and-deletes"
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

_KEY = "loyalty_key"


def _template(domain, object_type, description, expiration_days, with_object_type=True):
    resources = {"Domain": {"Type": "AWS::CustomerProfiles::Domain", "Properties": {
        "DomainName": domain,
        "DefaultExpirationDays": 30,
    }}}
    outputs = {"DomainRef": {"Value": {"Ref": "Domain"}}}
    if with_object_type:
        resources["Loyalty"] = {"Type": "AWS::CustomerProfiles::ObjectType", "Properties": {
            "DomainName": {"Ref": "Domain"},
            "ObjectTypeName": object_type,
            "Description": description,
            "ExpirationDays": expiration_days,
            "AllowProfileCreation": True,
            "Fields": [
                {"Name": "member", "ObjectTypeField": {
                    "Source": "_source.memberId", "Target": "_profile.AccountNumber",
                    "ContentType": "STRING"}},
                {"Name": "tier", "ObjectTypeField": {
                    "Source": "_source.tier", "Target": "_profile.Attributes.tier",
                    "ContentType": "STRING"}},
            ],
            "Keys": [{"Name": _KEY, "ObjectTypeKeyList": [
                {"FieldNames": ["member"], "StandardIdentifiers": ["PROFILE", "UNIQUE"]}]}],
            "Tags": [{"Key": "sim2real-objecttype", "Value": object_type}],
        }}
        outputs["TypeRef"] = {"Value": {"Ref": "Loyalty"}}
        outputs["TypeCreatedAt"] = {"Value": {"Fn::GetAtt": ["Loyalty", "CreatedAt"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_type_names(profiles, domain):
    names, token = [], None
    while True:
        kw = {"DomainName": domain, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = profiles.list_profile_object_types(**kw)
        names += [item["ObjectTypeName"] for item in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return names


def _own_tags(tag_map):
    return {k: v for k, v in tag_map.items() if not k.startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation profile object type reads back through Customer Profiles and ingests data.

    An object put through it creates a profile keyed on its field; an update changes it in place,
    dropping it removes the type while the domain answers; deleting the stack removes the domain.
    """
    cf = ctx.client("cloudformation")
    profiles = ctx.client("customer-profiles")
    stack = ctx.unique_name("sim2real-cfncp-ot-")
    domain = ctx.unique_name("sim2real-cfncp-ot-d-")
    object_type = ctx.unique_name("sim2real_loyalty_").replace("-", "_")

    stack_id = create_stack(ctx, cf, stack, _template(domain, object_type, "loyalty members", 7))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["DomainRef"] == domain, f"Domain Ref {out['DomainRef']!r} != {domain!r}"
    listed = until(lambda: _listed_type_names(profiles, domain), lambda names: object_type in names)
    assert listed == [object_type], f"ListProfileObjectTypes in the domain: {listed!r}"
    assert out["TypeRef"] == f"{domain}|{object_type}", f"ObjectType Ref {out['TypeRef']!r}"

    got = profiles.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type)
    seen = {k: got.get(k) for k in ("ObjectTypeName", "Description", "ExpirationDays",
                                    "AllowProfileCreation", "Fields", "Keys")}
    want = {
        "ObjectTypeName": object_type, "Description": "loyalty members", "ExpirationDays": 7,
        "AllowProfileCreation": True,
        "Fields": {
            "member": {"Source": "_source.memberId", "Target": "_profile.AccountNumber",
                       "ContentType": "STRING"},
            "tier": {"Source": "_source.tier", "Target": "_profile.Attributes.tier",
                     "ContentType": "STRING"},
        },
        "Keys": {_KEY: [{"FieldNames": ["member"], "StandardIdentifiers": ["PROFILE", "UNIQUE"]}]},
    }
    assert seen == want, f"GetProfileObjectType read {seen!r}, expected {want!r}"
    tag_map = got.get("Tags", {})
    assert _own_tags(tag_map) == {"sim2real": stack, "sim2real-objecttype": object_type}, (
        f"object type tags {tag_map!r}"
    )
    created = datetime.fromisoformat(out["TypeCreatedAt"].replace("Z", "+00:00"))
    assert created == got["CreatedAt"], (
        f"GetAtt CreatedAt {out['TypeCreatedAt']!r}, service CreatedAt {got['CreatedAt']!r}"
    )

    # The type's use: an object put through it creates a profile found by the type's own key.
    member = ctx.unique_name("m-")
    profiles.put_profile_object(DomainName=domain, ObjectTypeName=object_type,
                                Object=json.dumps({"memberId": member, "tier": "gold"}))
    found = until(
        lambda: profiles.search_profiles(DomainName=domain, KeyName=_KEY, Values=[member])["Items"],
        lambda items: len(items) == 1,
    )
    person = {k: found[0].get(k) for k in ("AccountNumber", "Attributes")}
    assert person == {"AccountNumber": member, "Attributes": {"tier": "gold"}}, (
        f"profile created from the object reads {person!r}"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, object_type, "loyalty members v2", 14))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}"
    after = profiles.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type)
    changed = {k: after.get(k) for k in ("Description", "ExpirationDays", "CreatedAt")}
    assert changed == {"Description": "loyalty members v2", "ExpirationDays": 14,
                       "CreatedAt": got["CreatedAt"]}, f"updated type reads {changed!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(domain, object_type, "x", 14, with_object_type=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"type-removing update ended {status!r}"
    until(lambda: _listed_type_names(profiles, domain), lambda names: object_type not in names)
    child_gone = (
        "ResourceNotFoundException",
        f"ObjectType {object_type} not found",
    )
    expect_error(
        lambda: profiles.get_profile_object_type(DomainName=domain, ObjectTypeName=object_type),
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
