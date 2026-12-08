"""deploy-datazone-environment-actions-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-environment-actions-round-trip-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline in seconds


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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

_LINK_ONE = "https://console.aws.amazon.com/athena/home"
_LINK_TWO = "https://console.aws.amazon.com/glue/home"
_ACTION_GONE = ("ResourceNotFoundException", "Environment Action not found")
_DOMAIN_GONE = ("AccessDeniedException",
                "User is not permitted to perform operation: GetEnvironmentAction")


def _datazone_trusting_role():
    """An IAM role DataZone may assume from this account only, with no permissions of its own."""
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
        }],
    }}}


def _stack_body(names, blueprint_id=None, action=None):
    """Domain, project and roles; with a blueprint, a custom-service environment and maybe an action.

    ``action`` is ``(name, description, uri)`` for the AWS::DataZone::EnvironmentActions resource.
    """
    resources = {
        "DomainRole": _datazone_trusting_role(),
        "EnvironmentRole": _datazone_trusting_role(),
        "Domain": {"Type": "AWS::DataZone::Domain", "Properties": {
            "Name": names["domain"],
            "DomainExecutionRole": {"Fn::GetAtt": ["DomainRole", "Arn"]},
            "SingleSignOn": {"Type": "DISABLED"},
        }},
        "Project": {"Type": "AWS::DataZone::Project", "Properties": {
            "DomainIdentifier": {"Fn::GetAtt": ["Domain", "Id"]},
            "Name": names["project"],
        }},
    }
    outputs = {
        "DomainId": {"Value": {"Fn::GetAtt": ["Domain", "Id"]}},
        "ProjectId": {"Value": {"Fn::GetAtt": ["Project", "Id"]}},
        "EnvironmentRoleArn": {"Value": {"Fn::GetAtt": ["EnvironmentRole", "Arn"]}},
    }
    if blueprint_id is not None:
        resources["Environment"] = {"Type": "AWS::DataZone::Environment", "Properties": {
            "DomainIdentifier": {"Fn::GetAtt": ["Domain", "Id"]},
            "ProjectIdentifier": {"Fn::GetAtt": ["Project", "Id"]},
            "Name": names["environment"],
            "EnvironmentBlueprintIdentifier": blueprint_id,
            "EnvironmentAccountIdentifier": {"Ref": "AWS::AccountId"},
            "EnvironmentAccountRegion": {"Ref": "AWS::Region"},
            "EnvironmentRoleArn": {"Fn::GetAtt": ["EnvironmentRole", "Arn"]},
        }}
        outputs["EnvironmentId"] = {"Value": {"Fn::GetAtt": ["Environment", "Id"]}}
    if action is not None:
        name, description, uri = action
        resources["ConsoleLink"] = {"Type": "AWS::DataZone::EnvironmentActions", "Properties": {
            "DomainIdentifier": {"Fn::GetAtt": ["Domain", "Id"]},
            "EnvironmentIdentifier": {"Fn::GetAtt": ["Environment", "Id"]},
            "Name": name,
            "Description": description,
            "Parameters": {"Uri": uri},
        }}
        outputs.update({
            "ActionRef": {"Value": {"Ref": "ConsoleLink"}},
            "ActionId": {"Value": {"Fn::GetAtt": ["ConsoleLink", "Id"]}},
            "ActionDomainId": {"Value": {"Fn::GetAtt": ["ConsoleLink", "DomainId"]}},
            "ActionEnvironmentId": {"Value": {"Fn::GetAtt": ["ConsoleLink", "EnvironmentId"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _deploy_domain_stack(ctx, cf, names, tries=3):
    """Create the base stack; a domain refused only because its new role is not yet assumable is
    re-created in a fresh stack, at most ``tries`` times. Returns the stack id."""
    for attempt in range(tries):
        stack_id = create_stack(ctx, cf, names["stack"], _stack_body(names),
                                Capabilities=["CAPABILITY_IAM"])
        status = wait_stack(cf, stack_id)
        if status == "CREATE_COMPLETE":
            return stack_id
        events = stack_events(cf, stack_id)
        reason = failed_reason(events, "Domain") if any(
            e["LogicalResourceId"] == "Domain" and e["ResourceStatus"] == "CREATE_FAILED"
            for e in events) else ""
        if attempt + 1 == tries or not reason.startswith(
                'Resource handler returned message: "Unable to assume role'):
            raise AssertionError(f"base stack ended {status!r}: {decisive_rows(events)!r}")
        delete_stack(cf, stack_id)
        names["stack"] = ctx.unique_name("sim2real-dzenvact-")
        names["domain"] = names["stack"]
    raise AssertionError("unreachable")


def _update(cf, stack_id, body, what):
    cf.update_stack(StackName=stack_id, TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    if status != "UPDATE_COMPLETE":
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in stack_events(cf, stack_id)[-12:] if e["ResourceStatus"].endswith("FAILED")]
        raise AssertionError(f"{what} ended {status!r}: {failed!r}")


def _listed_actions(dz, domain_id, env_id):
    """``{name: id}`` of every action ListEnvironmentActions returns for the environment."""
    return {a["name"]: a["id"] for a in paginate(
        dz, "list_environment_actions", "items",
        domainIdentifier=domain_id, environmentIdentifier=env_id)}


def _listed_domains(dz):
    """``{id: status}`` of every domain ListDomains returns, across all pages."""
    return {d["id"]: d["status"] for d in paginate(dz, "list_domains", "items")}


def _action_view(dz, domain_id, env_id, action_id):
    got = dz.get_environment_action(domainIdentifier=domain_id, environmentIdentifier=env_id,
                                    identifier=action_id)
    return {k: got.get(k) for k in ("id", "domainId", "environmentId", "name", "description",
                                    "parameters")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DataZone environment action reads back through DataZone as templated.

    Ref, Id and owner ids match DataZone's list and read; an edit keeps the id, dropping it makes the
    read refuse it, and after the stack delete ListDomains omits the domain and the read is refused.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    stack = ctx.unique_name("sim2real-dzenvact-")
    names = {"stack": stack, "domain": stack,
             "project": ctx.unique_name("sim2real-dzenvact-proj-"),
             "environment": ctx.unique_name("sim2real-dzenvact-env-")}
    first = (ctx.unique_name("sim2real-link-"), "Query editor for the project", _LINK_ONE)
    second = (ctx.unique_name("sim2real-link-"), "Data catalog for the project", _LINK_TWO)

    stack_id = _deploy_domain_stack(ctx, cf, names)
    domain_id = stack_outputs(cf, stack_id)["DomainId"]

    # The custom AWS service blueprint is managed and provisions nothing; enabling it is setup.
    managed = [b["id"] for b in paginate(dz, "list_environment_blueprints", "items",
                                         domainIdentifier=domain_id, managed=True)
               if b["name"] == "CustomAwsService"]
    assert len(managed) == 1, f"managed CustomAwsService blueprints in the domain: {managed!r}"
    blueprint_id = managed[0]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id,
        enabledRegions=[ctx.region])
    state = {"configured": True}

    def _release_blueprint(sid=stack_id, did=domain_id, bid=blueprint_id):
        """Drop the environment from the stack if it is still there, then disable the blueprint."""
        if not state["configured"]:
            return
        live = {r["LogicalResourceId"] for r in cf.describe_stack_resources(
            StackName=sid)["StackResources"]}
        if "Environment" in live:
            _update(cf, sid, _stack_body(names), "environment-dropping update")
        dz.delete_environment_blueprint_configuration(
            domainIdentifier=did, environmentBlueprintIdentifier=bid)
        state["configured"] = False

    ctx.on_cleanup(_release_blueprint)

    _update(cf, stack_id, _stack_body(names, blueprint_id, first), "action-adding update")
    out = stack_outputs(cf, stack_id)
    env_id, action_id = out["EnvironmentId"], out["ActionId"]

    env = dz.get_environment(domainIdentifier=domain_id, identifier=env_id)
    got_env = {k: env.get(k) for k in ("name", "projectId", "environmentBlueprintId",
                                       "awsAccountId", "awsAccountRegion", "status")}
    want_env = {"name": names["environment"], "projectId": out["ProjectId"],
                "environmentBlueprintId": blueprint_id, "awsAccountId": ctx.account,
                "awsAccountRegion": ctx.region, "status": "ACTIVE"}
    assert got_env == want_env, f"GetEnvironment reads {got_env!r}, expected {want_env!r}"

    listed = until(lambda: _listed_actions(dz, domain_id, env_id), lambda m: first[0] in m)
    assert listed == {first[0]: action_id}, (
        f"ListEnvironmentActions reads {listed!r}, expected only {first[0]!r} with the GetAtt Id"
    )
    ids = (out["ActionRef"], out["ActionDomainId"], out["ActionEnvironmentId"])
    want_ids = (f"{domain_id}|{env_id}|{action_id}", domain_id, env_id)
    assert ids == want_ids, f"Ref/DomainId/EnvironmentId {ids!r}, expected {want_ids!r}"
    view = _action_view(dz, domain_id, env_id, action_id)
    want = {"id": action_id, "domainId": domain_id, "environmentId": env_id, "name": first[0],
            "description": first[1], "parameters": {"awsConsoleLink": {"uri": first[2]}}}
    assert view == want, f"GetEnvironmentAction reads {view!r}, expected {want!r}"

    # Name, Description and Parameters update without interruption: the same id, new values.
    _update(cf, stack_id, _stack_body(names, blueprint_id, second), "action-editing update")
    after = stack_outputs(cf, stack_id)
    assert after["ActionId"] == action_id, (
        f"an in-place update replaced the action: Id {after['ActionId']!r} != {action_id!r}"
    )
    view = until(lambda: _action_view(dz, domain_id, env_id, action_id),
                 lambda v: v["name"] == second[0])
    want = {"id": action_id, "domainId": domain_id, "environmentId": env_id, "name": second[0],
            "description": second[1], "parameters": {"awsConsoleLink": {"uri": second[2]}}}
    assert view == want, f"after the edit GetEnvironmentAction reads {view!r}, expected {want!r}"

    # The child's own delete: the environment still answers while its action is refused.
    _update(cf, stack_id, _stack_body(names, blueprint_id), "action-dropping update")
    left = until(lambda: _listed_actions(dz, domain_id, env_id), lambda m: not m)
    assert left == {}, f"the dropped action is still listed: {left!r}"
    expect_error(lambda: dz.get_environment_action(
        domainIdentifier=domain_id, environmentIdentifier=env_id, identifier=action_id), *_ACTION_GONE)
    env = dz.get_environment(domainIdentifier=domain_id, identifier=env_id)
    assert (env["id"], env["status"]) == (env_id, "ACTIVE"), (
        f"the environment reads {(env['id'], env['status'])!r} after its action was dropped"
    )

    _release_blueprint()
    # GetEnvironmentAction on these ids succeeded above with these credentials; the domain is live.
    live = dz.get_domain(identifier=domain_id)
    assert (live["id"], live["status"]) == (domain_id, "AVAILABLE"), (
        f"before the stack delete GetDomain reads {(live['id'], live['status'])!r}"
    )
    before = _listed_domains(dz)
    assert before.get(domain_id) == "AVAILABLE", (
        f"before the stack delete ListDomains gives the domain status {before.get(domain_id)!r}"
    )
    delete_stack(cf, stack_id)
    after = until(lambda: _listed_domains(dz), lambda m: domain_id not in m)
    assert domain_id not in after, "ListDomains still lists the domain after the stack delete"
    expect_error(lambda: dz.get_environment_action(
        domainIdentifier=domain_id, environmentIdentifier=env_id, identifier=action_id),
        *_DOMAIN_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
