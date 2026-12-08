"""deploy-datazone-owner-user-round-trip-then-stack-delete-removes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-owner-user-round-trip-then-stack-delete-removes"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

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


# ---- Check-specific: the template, then run(). ----

_DZ_GONE = ("ResourceNotFoundException",)
_IAM_GONE = ("NoSuchEntity",)
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_UNIT_ID = re.compile(r"[a-z0-9_\-]{1,256}")
_PROFILE_ID = re.compile(
    r"(?:[0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
)


def _shaped(pattern, value, what):
    """``value`` when it has the documented id shape; a malformed id fails where it is returned."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{what} {value!r} is malformed"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, prefix, principal):
    """An IAM role with no permissions, trusting ``principal``; deleted at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal,
        "Action": ["sts:AssumeRole", "sts:TagSession"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), *_IAM_GONE))
    return arn


def _domain_listing(dz, domain_id):
    """The ListDomains row of ``domain_id`` across every page, or None once it is gone."""
    rows = [d for d in paginate(dz, "list_domains", "items") if d["id"] == domain_id]
    return rows[0] if rows else None


def _drop_domain(dz, domain_id, budget_s=600.0):
    """Delete the domain and its children, then poll ListDomains until it is gone or DELETED."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _DZ_GONE:
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        row = _domain_listing(dz, domain_id)
        if row is None or row["status"] == "DELETED":
            return
        if row["status"] == "DELETION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain delete ended {row['status']!r}")
        time.sleep(2)


def _new_domain(ctx, dz, exec_role_arn):
    """A DataZone domain run by ``exec_role_arn``, AVAILABLE; deleted (and awaited) at cleanup.

    A role IAM has only just created can be refused once while it propagates, so the create is
    retried a bounded number of times on that refusal alone.
    """
    name = ctx.unique_name("sim2real-dzown-dom-")
    delay = 2.0
    for attempt in range(1, 9):
        try:
            domain_id = dz.create_domain(name=name, domainExecutionRole=exec_role_arn,
                                         tags={"sim2real": name})["id"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = ("AccessDeniedException", f"Unable to assume role '{exec_role_arn}'")
            if (err.get("Code"), err.get("Message")) != propagating or attempt == 8:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    ctx.on_cleanup(lambda: _drop_domain(dz, domain_id))
    domain = until(lambda: dz.get_domain(identifier=domain_id),
                   lambda d: d["status"] != "CREATING", timeout_s=600.0)
    assert domain["status"] == "AVAILABLE", f"domain ended {domain['status']!r}"
    return domain


def _user_owner_ids(dz, domain_id, unit_id):
    owners = paginate(dz, "list_entity_owners", "owners", domainIdentifier=domain_id,
                      entityType="DOMAIN_UNIT", entityIdentifier=unit_id)
    return sorted(o["user"]["userId"] for o in owners if "user" in o)


def _template(domain_id, unit_id, user_arn):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"UnitOwner": {"Type": "AWS::DataZone::Owner", "Properties": {
            "DomainIdentifier": domain_id,
            "EntityType": "DOMAIN_UNIT",
            "EntityIdentifier": unit_id,
            "Owner": {"User": {"UserIdentifier": user_arn}},
        }}},
        "Outputs": {
            "OwnerRef": {"Value": {"Ref": "UnitOwner"}},
            "OwnerId": {"Value": {"Fn::GetAtt": ["UnitOwner", "OwnerIdentifier"]}},
            "OwnerKind": {"Value": {"Fn::GetAtt": ["UnitOwner", "OwnerType"]}},
        },
    })


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's DataZone Owner makes an IAM role a domain unit owner, read back through DataZone.

    Ref, OwnerIdentifier and OwnerType match the listed owner and the role's user profile, and
    deleting the stack removes that owner from the domain unit, which still exists.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    iam = ctx.client("iam")

    # Roles first, so LIFO deletes them only after the domain that uses one is gone.
    exec_arn = _make_role(ctx, iam, "sim2real-dzown-exec-",
                          {"Service": "datazone.amazonaws.com"})
    user_arn = _make_role(ctx, iam, "sim2real-dzown-user-",
                          {"AWS": f"arn:{exec_arn.split(':')[1]}:iam::{ctx.account}:root"})
    domain = _new_domain(ctx, dz, exec_arn)
    domain_id = _shaped(_DOMAIN_ID, domain["id"], "domain id")
    unit_name = ctx.unique_name("sim2real-dzown-unit-")
    unit_id = dz.create_domain_unit(domainIdentifier=domain_id, name=unit_name,
                                    parentDomainUnitIdentifier=domain["rootDomainUnitId"])["id"]
    _shaped(_UNIT_ID, unit_id, "domain unit id")
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_domain_unit(domainIdentifier=domain_id, identifier=unit_id),
        *_DZ_GONE))
    # The role becomes a DataZone user of the domain; the profile is the domain's own child.
    profile_id = dz.create_user_profile(domainIdentifier=domain_id, userIdentifier=user_arn,
                                        userType="IAM_ROLE")["id"]
    _shaped(_PROFILE_ID, profile_id, "user profile id")
    before = _user_owner_ids(dz, domain_id, unit_id)
    assert profile_id not in before, f"the new user profile already owns the unit: {before!r}"

    stack = ctx.unique_name("sim2real-dzown-stack-")
    stack_id = create_stack(ctx, cf, stack, _template(domain_id, unit_id, user_arn))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)

    # The owner list is read until it settles with exactly one owner more than before.
    after = until(lambda: _user_owner_ids(dz, domain_id, unit_id),
                  lambda ids: len(ids) == len(before) + 1)
    added = sorted(set(after) - set(before))
    assert len(added) == 1 and set(before) <= set(after), (
        f"owners before {before!r}, after the stack {after!r}"
    )
    assert added == [profile_id], f"the stack added owners {added!r}, expected the role's profile"
    owner_id = added[0]
    assert (out["OwnerId"], out["OwnerKind"]) == (owner_id, "USER"), (
        f"GetAtt OwnerIdentifier/OwnerType {(out['OwnerId'], out['OwnerKind'])!r}, "
        f"listed owner {(owner_id, 'USER')!r}"
    )
    want_ref = "|".join([domain_id, "DOMAIN_UNIT", unit_id, "USER", owner_id])
    assert out["OwnerRef"] == want_ref, f"Ref {out['OwnerRef']!r}, expected {want_ref!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="UnitOwner"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == want_ref, f"PhysicalResourceId {physical!r}, expected {want_ref!r}"

    # The template's UserIdentifier is the role ARN: DataZone resolves that ARN to the owner.
    profile = dz.get_user_profile(domainIdentifier=domain_id, userIdentifier=user_arn)
    got = (profile["id"], profile["type"], profile["details"]["iam"]["arn"])
    assert got == (owner_id, "IAM", user_arn), (
        f"user profile of the owner role reads {got!r}, expected {(owner_id, 'IAM', user_arn)!r}"
    )

    delete_stack(cf, stack_id)
    remaining = until(lambda: _user_owner_ids(dz, domain_id, unit_id),
                      lambda ids: owner_id not in ids)
    assert remaining == before, (
        f"after the stack delete the unit's owners are {remaining!r}, expected {before!r}"
    )
    unit = dz.get_domain_unit(domainIdentifier=domain_id, identifier=unit_id)
    assert (unit["id"], unit["name"]) == (unit_id, unit_name), (
        f"the domain unit reads {(unit['id'], unit['name'])!r} after the owner's removal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
