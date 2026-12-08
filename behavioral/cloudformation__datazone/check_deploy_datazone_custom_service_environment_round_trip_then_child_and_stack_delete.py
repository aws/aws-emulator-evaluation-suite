"""deploy-datazone-custom-service-environment-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-custom-service-environment-round-trip-then-child-and-stack-delete"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; answering past the deadline fails."""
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; a success runs ``undo(result)`` first."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_ENV_GONE = "ResourceNotFoundException"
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


def _stack_body(domain_name=None, blueprint_name=None, project_name=None, env_name=None,
                env_description=None):
    """Two roles; with a name also a domain; with a blueprint a project, its enablement and env."""
    resources = {
        "DomainExecRole": _service_role({"Ref": "AWS::AccountId"}),
        "EnvUserRole": _service_role({"Ref": "AWS::AccountId"}),
    }
    outputs = {"EnvUserRoleArn": {"Value": {"Fn::GetAtt": ["EnvUserRole", "Arn"]}}}
    if domain_name is not None:
        resources["Domain"] = {"Type": "AWS::DataZone::Domain", "Properties": {
            "Name": domain_name,
            "Description": "owner domain of a stack-managed environment",
            "DomainExecutionRole": {"Fn::GetAtt": ["DomainExecRole", "Arn"]},
            "SingleSignOn": {"Type": "DISABLED"},
        }}
        outputs["DomainRef"] = {"Value": {"Ref": "Domain"}}
        outputs["DomainExecRoleArn"] = {"Value": {"Fn::GetAtt": ["DomainExecRole", "Arn"]}}
    if blueprint_name is not None:
        resources["OwningProject"] = {"Type": "AWS::DataZone::Project", "Properties": {
            "DomainIdentifier": {"Ref": "Domain"}, "Name": project_name,
        }}
        resources["CustomBlueprintOn"] = {
            "Type": "AWS::DataZone::EnvironmentBlueprintConfiguration",
            "Properties": {
                "DomainIdentifier": {"Ref": "Domain"},
                "EnvironmentBlueprintIdentifier": blueprint_name,
                "EnabledRegions": [{"Ref": "AWS::Region"}],
            },
        }
    if env_name is not None:
        resources["ServiceEnv"] = {
            "Type": "AWS::DataZone::Environment",
            "DependsOn": "CustomBlueprintOn",
            "Properties": {
                "DomainIdentifier": {"Ref": "Domain"},
                "ProjectIdentifier": {"Fn::GetAtt": ["OwningProject", "Id"]},
                "Name": env_name,
                "Description": env_description,
                "EnvironmentBlueprintIdentifier": {
                    "Fn::GetAtt": ["CustomBlueprintOn", "EnvironmentBlueprintId"]},
                "EnvironmentAccountIdentifier": {"Ref": "AWS::AccountId"},
                "EnvironmentAccountRegion": {"Ref": "AWS::Region"},
                "EnvironmentRoleArn": {"Fn::GetAtt": ["EnvUserRole", "Arn"]},
            },
        }
        outputs.update({
            "EnvRef": {"Value": {"Ref": "ServiceEnv"}},
            "EnvId": {"Value": {"Fn::GetAtt": ["ServiceEnv", "Id"]}},
            "EnvDomainId": {"Value": {"Fn::GetAtt": ["ServiceEnv", "DomainId"]}},
            "EnvProjectId": {"Value": {"Fn::GetAtt": ["ServiceEnv", "ProjectId"]}},
            "EnvAccount": {"Value": {"Fn::GetAtt": ["ServiceEnv", "AwsAccountId"]}},
            "EnvRegion": {"Value": {"Fn::GetAtt": ["ServiceEnv", "AwsAccountRegion"]}},
            "EnvBlueprintId": {"Value": {"Fn::GetAtt": ["ServiceEnv", "EnvironmentBlueprintId"]}},
            "EnvProvider": {"Value": {"Fn::GetAtt": ["ServiceEnv", "Provider"]}},
        })
    if blueprint_name is not None:
        outputs.update({
            "ProjectId": {"Value": {"Fn::GetAtt": ["OwningProject", "Id"]}},
            "BlueprintCfgRef": {"Value": {"Ref": "CustomBlueprintOn"}},
            "BlueprintCfgId": {"Value": {"Fn::GetAtt": ["CustomBlueprintOn",
                                                        "EnvironmentBlueprintId"]}},
        })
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


def _domain_rows(dz, domain_id):
    return [d["status"] for d in paginate(dz, "list_domains", "items") if d["id"] == domain_id]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation custom-service DataZone environment reads back ACTIVE through DataZone.

    Ref, GetAtt and properties match GetEnvironment; a description edit keeps the id; dropping it
    leaves domain and project readable; deleting the stack drops the domain from ListDomains.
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
    _apply_update(ctx, cf, stack_id, _stack_body(stack))
    out = stack_outputs(cf, stack_id)
    domain_id = out["DomainRef"]
    domain = dz.get_domain(identifier=domain_id)
    got = {k: domain.get(k) for k in ("name", "description", "domainExecutionRole")}
    want = {"name": stack, "description": "owner domain of a stack-managed environment",
            "domainExecutionRole": out["DomainExecRoleArn"]}
    assert got == want, f"GetDomain reads {got!r}, expected {want!r}"
    assert domain["singleSignOn"]["type"] == "DISABLED", f"SSO {domain['singleSignOn']!r}"

    first = "environment, first description"
    _apply_update(ctx, cf, stack_id, _stack_body(stack, _BLUEPRINT, project_name, env_name,
                                                 first))
    out = stack_outputs(cf, stack_id)
    env_id, project_id = out["EnvId"], out["ProjectId"]

    # The enablement names the blueprint; DataZone lists that managed blueprint under the same id.
    found = [b["id"] for b in paginate(dz, "list_environment_blueprints", "items",
                                       domainIdentifier=domain_id, managed=True,
                                       name=_BLUEPRINT)]
    blueprint_id = out["BlueprintCfgId"]
    assert found == [blueprint_id], f"managed {_BLUEPRINT} blueprints {found!r}, GetAtt {out!r}"
    assert out["BlueprintCfgRef"] == f"{domain_id}|{blueprint_id}", (
        f"blueprint configuration Ref {out['BlueprintCfgRef']!r}"
    )
    cfg = dz.get_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id)
    assert cfg["enabledRegions"] == [ctx.region], f"enabled regions {cfg['enabledRegions']!r}"

    listed = until(lambda: _env_names(dz, domain_id, project_id), lambda r: env_name in r)
    assert listed == {env_name: env_id}, f"ListEnvironments in the project: {listed!r}"
    assert out["EnvRef"] == f"{domain_id}|{env_id}", f"Ref {out['EnvRef']!r}"

    env = until(lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
                lambda r: r["status"] not in _SETTLING, timeout_s=180.0)
    got = {k: env.get(k) for k in ("id", "name", "description", "domainId", "projectId",
                                   "awsAccountId", "awsAccountRegion", "environmentBlueprintId",
                                   "status")}
    want = {"id": env_id, "name": env_name, "description": first, "domainId": domain_id,
            "projectId": project_id, "awsAccountId": ctx.account, "awsAccountRegion": ctx.region,
            "environmentBlueprintId": blueprint_id, "status": "ACTIVE"}
    assert got == want, f"GetEnvironment reads {got!r}, expected {want!r}"
    attrs = {k: out[k] for k in ("EnvDomainId", "EnvProjectId", "EnvAccount", "EnvRegion",
                                 "EnvBlueprintId", "EnvProvider")}
    want_attrs = {"EnvDomainId": domain_id, "EnvProjectId": project_id,
                  "EnvAccount": ctx.account, "EnvRegion": ctx.region,
                  "EnvBlueprintId": blueprint_id, "EnvProvider": env["provider"]}
    assert attrs == want_attrs, f"GetAtt values {attrs!r}, expected {want_attrs!r}"
    role_rows = [r for r in env.get("provisionedResources", [])
                 if r.get("value") == out["EnvUserRoleArn"]]
    assert len(role_rows) == 1, (
        f"the templated role is not among provisionedResources {env.get('provisionedResources')!r}"
    )

    # Description is updatable in place: the same environment id carries the new text.
    second = "environment, second description"
    _apply_update(ctx, cf, stack_id, _stack_body(stack, _BLUEPRINT, project_name, env_name,
                                                 second))
    assert stack_outputs(cf, stack_id)["EnvId"] == env_id, "the description edit replaced it"
    env = until(lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
                lambda r: r["status"] not in _SETTLING and r.get("description") == second)
    assert (env["id"], env["status"]) == (env_id, "ACTIVE"), (
        f"after the edit GetEnvironment reads {(env['id'], env['status'])!r}"
    )

    # Child delete: the update drops only the environment; the domain and project still answer.
    _apply_update(ctx, cf, stack_id, _stack_body(stack, _BLUEPRINT, project_name))
    until_raises(lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
                 timeout_s=180.0)
    env_gone = (_ENV_GONE, "Environment not found")
    expect_error(lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id),
                 *env_gone)
    left = until(lambda: _env_names(dz, domain_id, project_id), lambda r: env_name not in r)
    assert left == {}, f"ListEnvironments after the drop: {left!r}"
    project = dz.get_project(domainIdentifier=domain_id, identifier=project_id)
    assert project["name"] == project_name, f"GetProject reads {project['name']!r}"
    domain = dz.get_domain(identifier=domain_id)
    assert (domain["id"], domain["name"]) == (domain_id, stack), (
        f"after the drop GetDomain reads {(domain['id'], domain['name'])!r}"
    )

    delete_stack(cf, stack_id)
    until(lambda: _domain_rows(dz, domain_id), lambda r: r == [], timeout_s=300.0)
    # Secondary: this principal read the domain above, so the refusal is the deleted id's, not ours.
    expect_error(lambda: dz.get_domain(identifier=domain_id), "AccessDeniedException", "")
    # Terminal: the account's domain list no longer holds the deleted domain.
    listed = _domain_rows(dz, domain_id)
    assert listed == [], f"the deleted domain still lists as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
