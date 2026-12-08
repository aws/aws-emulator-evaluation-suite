"""deploy-datazone-environment-unenabled-blueprint-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-datazone-environment-unenabled-blueprint-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def paginate(client, op, key, **kw):
    """Every item under ``key`` on every page of ``op``; a key the output lacks fails, not []."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId; raise unless DELETE_COMPLETE, naming each failed resource."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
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
    """CreateStack tagged with its unique run name, which propagates to taggable resources.

    The delete is registered before the call, so a stack AWS accepted is deleted even if it raises.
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


_BLUEPRINT = "CustomAwsService"
_SETTLING = frozenset({"CREATING", "UPDATING"})


def _service_role(account_ref):
    """An IAM role only DataZone, acting for this account, may assume; it holds no permissions."""
    return {"Type": "AWS::IAM::Role", "Properties": {"AssumeRolePolicyDocument": {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": account_ref}},
        }],
    }}}


def _stack_body(domain_name=None, project_name=None, blueprint_id=None, enabled=False,
                env_name=None):
    """Two roles; with a name a domain and project; then an environment, the blueprint enabled or not."""
    resources = {
        "DomainExecRole": _service_role({"Ref": "AWS::AccountId"}),
        "EnvUserRole": _service_role({"Ref": "AWS::AccountId"}),
    }
    outputs = {}
    if domain_name is not None:
        resources["Domain"] = {"Type": "AWS::DataZone::Domain", "Properties": {
            "Name": domain_name,
            "Description": "domain whose blueprint enablement is graded",
            "DomainExecutionRole": {"Fn::GetAtt": ["DomainExecRole", "Arn"]},
            "SingleSignOn": {"Type": "DISABLED"},
        }}
        resources["OwningProject"] = {"Type": "AWS::DataZone::Project", "Properties": {
            "DomainIdentifier": {"Ref": "Domain"}, "Name": project_name,
        }}
        outputs["DomainRef"] = {"Value": {"Ref": "Domain"}}
        outputs["ProjectId"] = {"Value": {"Fn::GetAtt": ["OwningProject", "Id"]}}
    env = {
        "Type": "AWS::DataZone::Environment",
        "Properties": {
            "DomainIdentifier": {"Ref": "Domain"},
            "ProjectIdentifier": {"Fn::GetAtt": ["OwningProject", "Id"]},
            "Name": env_name,
            "EnvironmentBlueprintIdentifier": blueprint_id,
            "EnvironmentAccountIdentifier": {"Ref": "AWS::AccountId"},
            "EnvironmentAccountRegion": {"Ref": "AWS::Region"},
            "EnvironmentRoleArn": {"Fn::GetAtt": ["EnvUserRole", "Arn"]},
        },
    }
    if enabled:
        resources["BlueprintEnabled"] = {
            "Type": "AWS::DataZone::EnvironmentBlueprintConfiguration",
            "Properties": {
                "DomainIdentifier": {"Ref": "Domain"},
                "EnvironmentBlueprintIdentifier": _BLUEPRINT,
                "EnabledRegions": [{"Ref": "AWS::Region"}],
            },
        }
        env["DependsOn"] = "BlueprintEnabled"
    if env_name is not None:
        resources["ServiceEnv"] = env
        outputs["EnvId"] = {"Value": {"Fn::GetAtt": ["ServiceEnv", "Id"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


_ROLE_LAG = re.compile(r"^Unable to assume role '[^']+'")


def _apply_update(ctx, cf, stack_id, body, attempts=3):
    """UpdateStack to ``body`` until UPDATE_COMPLETE; only a refusal to assume a new role retries.

    DataZone refuses a role IAM has not yet propagated; the rolled-back stack is updated again.
    """
    for attempt in range(1, attempts + 1):
        cf.update_stack(StackName=stack_id, TemplateBody=body, Capabilities=["CAPABILITY_IAM"])
        status = wait_stack(cf, stack_id, timeout_s=600.0)
        if status == "UPDATE_COMPLETE":
            return
        events = stack_events(cf, stack_id)
        begun = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                 and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
        reasons = [handler_reason(e.get("ResourceStatusReason"), ctx.account)
                   for e in events[begun[-1] if begun else 0:]
                   if e["ResourceStatus"] in ("CREATE_FAILED", "UPDATE_FAILED")
                   and e.get("PhysicalResourceId") != stack_id
                   and "Resource creation cancelled" not in (e.get("ResourceStatusReason") or "")]
        lag = bool(reasons) and all(_ROLE_LAG.match(m) for m, _ in reasons)
        assert status == "UPDATE_ROLLBACK_COMPLETE" and lag and attempt < attempts, (
            f"update ended {status!r} on attempt {attempt}: {reasons!r}"
        )
        time.sleep(2 * attempt)  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _env_names(dz, domain_id, project_id):
    return {e["name"]: e["id"] for e in paginate(
        dz, "list_environments", "items", domainIdentifier=domain_id,
        projectIdentifier=project_id)}


_REFUSED = (
    "Environment blueprint configuration not found for the account <account> and domain <name>. "
    "Please enable blueprint CustomAwsService in console. "
    "(Service: DataZone, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation DataZone environment of a blueprint its domain never enabled is refused.

    The update rolls back with DataZone's reason and no environment is listed; enabling the blueprint
    in the same template lets the identical environment deploy ACTIVE.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    stack = ctx.unique_name()
    project_name = ctx.unique_name()
    env_name = ctx.unique_name()

    stack_id = create_stack(ctx, cf, stack, _stack_body(), Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"role stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    _apply_update(ctx, cf, stack_id, _stack_body(stack, project_name))
    out = stack_outputs(cf, stack_id)
    domain_id, project_id = out["DomainRef"], out["ProjectId"]
    found = [b["id"] for b in paginate(dz, "list_environment_blueprints", "items",
                                       domainIdentifier=domain_id, managed=True,
                                       name=_BLUEPRINT)]
    assert len(found) == 1, f"managed {_BLUEPRINT} blueprints in the domain: {found!r}"
    blueprint_id = found[0]
    configs = paginate(dz, "list_environment_blueprint_configurations", "items",
                       domainIdentifier=domain_id)
    assert [c["environmentBlueprintId"] for c in configs] == [], f"enabled already: {configs!r}"

    # The one broken thing: the environment's blueprint has no configuration in its domain.
    cf.update_stack(StackName=stack_id, Capabilities=["CAPABILITY_IAM"], TemplateBody=_stack_body(
        stack, project_name, blueprint_id, enabled=False, env_name=env_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"unenabled-blueprint update ended {status!r}"
    events = stack_events(cf, stack_id)
    reason = failed_reason(events, "ServiceEnv")
    got = handler_reason(reason, ctx.account, stack, env_name, domain_id, project_id,
                         blueprint_id)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    listed = _env_names(dz, domain_id, project_id)
    assert listed == {}, f"the refused environment is listed: {listed!r}"

    # Control: the identical environment once the same template enables the blueprint.
    _apply_update(ctx, cf, stack_id, _stack_body(stack, project_name, blueprint_id, enabled=True,
                                                 env_name=env_name))
    env_id = stack_outputs(cf, stack_id)["EnvId"]
    listed = until(lambda: _env_names(dz, domain_id, project_id), lambda r: env_name in r)
    assert listed == {env_name: env_id}, f"ListEnvironments in the project: {listed!r}"
    env = until(lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
                lambda r: r["status"] not in _SETTLING, timeout_s=180.0)
    got = (env["environmentBlueprintId"], env["status"])
    assert got == (blueprint_id, "ACTIVE"), f"control environment reads {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
