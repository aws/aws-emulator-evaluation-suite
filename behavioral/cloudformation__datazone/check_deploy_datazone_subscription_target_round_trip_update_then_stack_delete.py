"""deploy-datazone-subscription-target-round-trip-update-then-stack-delete."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-subscription-target-round-trip-update-then-stack-delete"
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



# ---- Check-specific: the DataZone estate, the template, then run(). ----

_GONE = ("ResourceNotFoundException",)
_ISO = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z")


_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_RESOURCE_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


def _shaped(kind, value, pattern=_RESOURCE_ID):
    """``value`` once it matches DataZone's documented id pattern for ``kind``; else fail."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{kind} id {value!r} is malformed"
    return value


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _absent(read):
    """True once ``read()`` answers ResourceNotFoundException; any other error propagates."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _instant(text):
    """An ISO-8601 UTC attribute string as an aware datetime, truncated to microseconds."""
    m = _ISO.fullmatch(text)
    assert m, f"timestamp {text!r} is not ISO-8601 UTC"
    frac = (m.group(2) or "")[:6].ljust(6, "0")
    return datetime.datetime.fromisoformat(f"{m.group(1)}.{frac}+00:00")


def _service_role(ctx, iam, prefix):
    """An IAM role DataZone may assume, with no permissions; deleted after its users are gone."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _domain(ctx, dz, exec_role):
    """A DataZone domain, AVAILABLE; its delete waits until DataZone no longer reports it."""
    name = ctx.unique_name("sim2real-dzst-dom-")
    for attempt in range(1, 7):
        try:
            domain_id = dz.create_domain(name=name, domainExecutionRole=exec_role,
                                         tags={"sim2real": name})["id"]
            break
        except ClientError as exc:
            # A just-created execution role is not yet assumable; DataZone says so synchronously.
            if attempt == 6 or not exc.response["Error"]["Message"].startswith(
                    "Unable to assume role"):
                raise
            time.sleep(2 ** attempt)

    def delete_domain():
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
        # A deleted domain refuses reads of itself, so its end is read from the account listing.
        until(lambda: [d["status"] for d in paginate(dz, "list_domains", "items")
                       if d["id"] == domain_id], lambda s: s in ([], ["DELETED"]), 600.0)

    ctx.on_cleanup(_teardown(delete_domain, *_GONE))
    status = until(lambda: dz.get_domain(identifier=domain_id)["status"],
                   lambda s: s != "CREATING", 300.0)
    assert status == "AVAILABLE", f"domain settled on {status!r}"
    return domain_id


def _environment(ctx, dz, domain_id, project_id, env_role):
    """An ACTIVE environment of the managed CustomAwsService blueprint, using ``env_role``."""
    blueprints = paginate(dz, "list_environment_blueprints", "items", domainIdentifier=domain_id,
                          managed=True, name="CustomAwsService")
    assert len(blueprints) == 1, f"managed CustomAwsService blueprints: {blueprints!r}"
    blueprint_id = blueprints[0]["id"]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id,
        enabledRegions=[ctx.region])
    ctx.on_cleanup(_teardown(lambda: dz.delete_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id), *_GONE))
    env_id = dz.create_environment(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        name=ctx.unique_name("sim2real-dzst-env-"), environmentBlueprintIdentifier=blueprint_id,
        environmentAccountIdentifier=ctx.account, environmentAccountRegion=ctx.region)["id"]

    def delete_environment():
        dz.delete_environment(domainIdentifier=domain_id, identifier=env_id)
        until(lambda: _absent(lambda: dz.get_environment(domainIdentifier=domain_id,
                                                         identifier=env_id)), bool, 300.0)

    ctx.on_cleanup(_teardown(delete_environment, *_GONE))
    status = until(lambda: dz.get_environment(domainIdentifier=domain_id,
                                              identifier=env_id)["status"],
                   lambda s: s not in ("CREATING", "UPDATING"), 300.0)
    assert status == "DISABLED", f"an environment without a role settled on {status!r}"
    dz.associate_environment_role(domainIdentifier=domain_id, environmentIdentifier=env_id,
                                  environmentRoleArn=env_role)
    status = until(lambda: dz.get_environment(domainIdentifier=domain_id,
                                              identifier=env_id)["status"],
                   lambda s: s not in ("DISABLED", "UPDATING"), 300.0)
    assert status == "ACTIVE", f"the environment with a role settled on {status!r}"
    return env_id


def _template(domain_id, env_id, name, principals, manage_role, asset_type):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Target": {"Type": "AWS::DataZone::SubscriptionTarget", "Properties": {
            "DomainIdentifier": domain_id,
            "EnvironmentIdentifier": env_id,
            "Name": name,
            "Type": "BaseSubscriptionTargetType",
            "Provider": "sim2real-ledger",
            "ApplicableAssetTypes": [asset_type],
            "AuthorizedPrincipals": principals,
            "ManageAccessRole": manage_role,
            "SubscriptionTargetConfig": [],
        }}},
        "Outputs": {
            "Ref": {"Value": {"Ref": "Target"}},
            "Id": {"Value": {"Fn::GetAtt": ["Target", "Id"]}},
            "DomainId": {"Value": {"Fn::GetAtt": ["Target", "DomainId"]}},
            "EnvironmentId": {"Value": {"Fn::GetAtt": ["Target", "EnvironmentId"]}},
            "ProjectId": {"Value": {"Fn::GetAtt": ["Target", "ProjectId"]}},
            "CreatedAt": {"Value": {"Fn::GetAtt": ["Target", "CreatedAt"]}},
        },
    })


def _listed(dz, domain_id, env_id, name):
    """Ids of the environment's subscription targets named ``name``, across every page."""
    return [t["id"] for t in paginate(dz, "list_subscription_targets", "items",
                                      domainIdentifier=domain_id, environmentIdentifier=env_id)
            if t["name"] == name]


def _read(dz, domain_id, env_id, target_id):
    t = dz.get_subscription_target(domainIdentifier=domain_id, environmentIdentifier=env_id,
                                   identifier=target_id)
    keys = ("id", "name", "type", "provider", "domainId", "environmentId", "projectId",
            "applicableAssetTypes", "manageAccessRole", "subscriptionTargetConfig")
    got = {k: t.get(k) for k in keys}
    got["authorizedPrincipals"] = sorted(t.get("authorizedPrincipals", []))
    return got, t


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DataZone subscription target reads back through DataZone, updates in place
    and is gone after the stack is deleted while its environment still answers.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    exec_role = _service_role(ctx, iam, "sim2real-dzst-exec-")
    env_role = _service_role(ctx, iam, "sim2real-dzst-envr-")
    reader_role = _service_role(ctx, iam, "sim2real-dzst-read-")
    manage_role = _service_role(ctx, iam, "sim2real-dzst-mng-")

    domain_id = _shaped("domain", _domain(ctx, dz, exec_role), _DOMAIN_ID)
    project_id = _shaped("project", dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzst-proj-"))["id"])
    ctx.on_cleanup(_teardown(lambda: dz.delete_project(domainIdentifier=domain_id,
                                                       identifier=project_id), *_GONE))
    asset_type = ctx.unique_name("Sim2realLedgerType")
    dz.create_asset_type(domainIdentifier=domain_id, name=asset_type, formsInput={},
                         owningProjectIdentifier=project_id)
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset_type(domainIdentifier=domain_id,
                                                          identifier=asset_type), *_GONE))
    env_id = _shaped("environment", _environment(ctx, dz, domain_id, project_id, env_role))

    stack = ctx.unique_name("sim2real-dzst-stack-")
    name = ctx.unique_name("sim2real-dzst-target-")
    stack_id = create_stack(ctx, cf, stack, _template(
        domain_id, env_id, name, [env_role], manage_role, asset_type))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    target_id = _shaped("subscription target", out["Id"])

    listed = until(lambda: _listed(dz, domain_id, env_id, name), bool)
    assert listed == [target_id], f"ListSubscriptionTargets for {name!r}: {listed!r}"
    assert out["Ref"] == f"{domain_id}|{env_id}|{target_id}", f"Ref {out['Ref']!r}"
    got, raw = _read(dz, domain_id, env_id, target_id)
    want = {"id": target_id, "name": name, "type": "BaseSubscriptionTargetType",
            "provider": "sim2real-ledger", "domainId": domain_id, "environmentId": env_id,
            "projectId": project_id, "applicableAssetTypes": [asset_type],
            "manageAccessRole": manage_role, "subscriptionTargetConfig": [],
            "authorizedPrincipals": [env_role]}
    assert got == want, f"GetSubscriptionTarget reads {got!r}, expected {want!r}"
    atts = {k: out[k] for k in ("DomainId", "EnvironmentId", "ProjectId")}
    assert atts == {"DomainId": domain_id, "EnvironmentId": env_id, "ProjectId": project_id}, (
        f"GetAtt values {atts!r}"
    )
    assert _instant(out["CreatedAt"]) == raw["createdAt"], (
        f"GetAtt CreatedAt {out['CreatedAt']!r}, service createdAt {raw['createdAt']!r}"
    )

    # An in-place update: a new name and a second authorized principal on the same target id.
    renamed = ctx.unique_name("sim2real-dzst-renamed-")
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        domain_id, env_id, renamed, [env_role, reader_role], manage_role, asset_type))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["Id"] == target_id, "the update replaced the target"
    got, _ = _read(dz, domain_id, env_id, target_id)
    want.update(name=renamed, authorizedPrincipals=sorted([env_role, reader_role]))
    assert got == want, f"after the update GetSubscriptionTarget reads {got!r}, expected {want!r}"
    listed = until(lambda: _listed(dz, domain_id, env_id, renamed), bool)
    assert listed == [target_id], f"ListSubscriptionTargets for {renamed!r}: {listed!r}"
    old = _listed(dz, domain_id, env_id, name)
    assert old == [], f"the old name is still listed: {old!r}"

    delete_stack(cf, stack_id)
    try:
        ghost = dz.get_subscription_target(domainIdentifier=domain_id,
                                           environmentIdentifier=env_id, identifier=target_id)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the deleted target still reads back: {ghost!r}")
    assert refused == ("ResourceNotFoundException", "subscriptionTarget entity not found"), (
        f"GetSubscriptionTarget after the stack delete refused with {refused!r}"
    )
    left = until(lambda: _listed(dz, domain_id, env_id, renamed), lambda r: r == [])
    assert left == [], f"the deleted target is still listed: {left!r}"
    env = dz.get_environment(domainIdentifier=domain_id, identifier=env_id)
    assert env["status"] == "ACTIVE", f"the environment reads {env['status']!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
