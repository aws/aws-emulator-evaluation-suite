"""deploy-datazone-glue-data-source-without-manage-access-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-glue-data-source-without-manage-access-role-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "datazone"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack delete, from the call to DELETE_COMPLETE
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the DataZone estate the data source lives in, the template, run(). ----

_DZ_GONE = "ResourceNotFoundException"
_PERMISSION_LAG = ("AccessDeniedException", "ValidationException")


def _undo(fn, *gone: str):
    """A cleanup calling ``fn()``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _absent(read, *gone: str) -> bool:
    """True when ``read()`` answers one of ``gone``; another error propagates."""
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in gone:
            return True
        raise
    return False


def _after_role_propagates(call):
    """``call()``, retried with backoff (10 tries) while a just-made role is not yet usable."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PERMISSION_LAG or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("role never became usable")


def _service_role(ctx, iam, prefix: str, actions: list[str] | None) -> str:
    """An IAM role DataZone may assume in this account, with an optional inline allow."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if actions:
        doc = {"Version": "2012-10-17",
               "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
        iam.put_role_policy(RoleName=name, PolicyName="dz-access", PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(_undo(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="dz-access"), "NoSuchEntity"
        ))
    return arn


def _domain(ctx, dz, exec_role: str) -> str:
    domain_id = _after_role_propagates(lambda: dz.create_domain(
        name=ctx.unique_name("sim2real-dzds-dom-"), domainExecutionRole=exec_role,
        description="sim2real data source owner", tags={"sim2real": CHECK},
    ))["id"]

    def remove() -> None:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
        # A domain past deletion answers AccessDeniedException instead of not-found.
        until(lambda: _absent(lambda: dz.get_domain(identifier=domain_id),
                              _DZ_GONE, "AccessDeniedException"), bool, timeout_s=600.0)

    ctx.on_cleanup(_undo(remove, _DZ_GONE))
    status = until(lambda: dz.get_domain(identifier=domain_id)["status"],
                   lambda s: s != "CREATING", timeout_s=300.0)
    assert status == "AVAILABLE", f"domain settled on {status!r}, expected 'AVAILABLE'"
    return domain_id


def _project(ctx, dz, domain_id: str) -> str:
    project_id = _after_role_propagates(lambda: dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzds-prj-"),
    ))["id"]

    def remove() -> None:
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id)
        until(lambda: _absent(lambda: dz.get_project(domainIdentifier=domain_id,
                                                     identifier=project_id), _DZ_GONE),
              bool, timeout_s=300.0)

    ctx.on_cleanup(_undo(remove, _DZ_GONE))
    return project_id


def _environment(ctx, dz, domain_id: str, project_id: str, user_role: str):
    """An ACTIVE CustomAwsService environment whose blueprint configuration names no access role."""
    found = [b for b in paginate(dz, "list_environment_blueprints", "items",
                                 domainIdentifier=domain_id, managed=True)
             if b["name"] == "CustomAwsService"]
    assert len(found) == 1, f"managed CustomAwsService blueprints: {found!r}"
    blueprint = found[0]["id"]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint,
        enabledRegions=[ctx.region],
    )
    ctx.on_cleanup(_undo(lambda: dz.delete_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint), _DZ_GONE))
    env_id = dz.create_environment(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        name=ctx.unique_name("sim2real-dzds-env-"), environmentBlueprintIdentifier=blueprint,
        environmentAccountIdentifier=ctx.account, environmentAccountRegion=ctx.region,
    )["id"]

    def remove() -> None:
        dz.delete_environment(domainIdentifier=domain_id, identifier=env_id)
        until(lambda: _absent(lambda: dz.get_environment(domainIdentifier=domain_id,
                                                         identifier=env_id), _DZ_GONE),
              bool, timeout_s=300.0)

    ctx.on_cleanup(_undo(remove, _DZ_GONE))

    def read():
        return dz.get_environment(domainIdentifier=domain_id, identifier=env_id)["status"]

    status = until(read, lambda s: s not in ("CREATING", "UPDATING"), timeout_s=300.0)
    assert status == "DISABLED", f"role-less environment settled on {status!r}"
    dz.associate_environment_role(domainIdentifier=domain_id, environmentIdentifier=env_id,
                                  environmentRoleArn=user_role)
    ctx.on_cleanup(_undo(lambda: dz.disassociate_environment_role(
        domainIdentifier=domain_id, environmentIdentifier=env_id, environmentRoleArn=user_role),
        _DZ_GONE))
    status = until(read, lambda s: s not in ("DISABLED", "UPDATING"), timeout_s=300.0)
    assert status == "ACTIVE", f"environment with a role settled on {status!r}"
    return env_id, blueprint


def _glue_database(ctx, glue) -> str:
    name = ctx.unique_name("sim2real-dzds-db-").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real catalog"},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _template(domain_id, project_id, env_id, database, name, description):
    source = {"Type": "AWS::DataZone::DataSource", "Properties": {
        "DomainIdentifier": domain_id,
        "ProjectIdentifier": project_id,
        "EnvironmentIdentifier": env_id,
        "Name": name,
        "Description": description,
        "Type": "GLUE",
        "EnableSetting": "DISABLED",
        "PublishOnImport": False,
        "Recommendation": {"EnableBusinessNameGeneration": False},
        "Configuration": {"GlueRunConfiguration": {"RelationalFilterConfigurations": [{
            "DatabaseName": database,
            "FilterExpressions": [{"Type": "INCLUDE", "Expression": "orders*"}],
        }]}},
    }}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Source": source},
        "Outputs": {
            "SourceRef": {"Value": {"Ref": "Source"}},
            "SourceId": {"Value": {"Fn::GetAtt": ["Source", "Id"]}},
            "SourceDomainId": {"Value": {"Fn::GetAtt": ["Source", "DomainId"]}},
            "SourceProjectId": {"Value": {"Fn::GetAtt": ["Source", "ProjectId"]}},
            "SourceEnvironmentId": {"Value": {"Fn::GetAtt": ["Source", "EnvironmentId"]}},
            "SourceStatus": {"Value": {"Fn::GetAtt": ["Source", "Status"]}},
        },
    })


_NO_ACCESS_ROLE = (
    "ManageAccessRoleArn has not been set in Environment Blueprint Configurations. "
    "(Service: DataZone, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _own_sources(dz, domain_id: str, project_id: str, name: str):
    return [s for s in paginate(dz, "list_data_sources", "items", domainIdentifier=domain_id,
                                projectIdentifier=project_id) if s["name"] == name]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's Glue DataZone data source is refused while the blueprint names no manage-access role.

    The stack rolls back and no source exists; once the configuration names the role, the identical
    template deploys a source that DataZone lists.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    glue = ctx.client("glue")

    exec_role = _service_role(ctx, iam, "sim2real-dzds-exec-", None)
    user_role = _service_role(ctx, iam, "sim2real-dzds-user-",
                              ["glue:GetDatabase", "glue:GetTables", "glue:GetTable"])
    access_role = _service_role(ctx, iam, "sim2real-dzds-access-",
                                ["glue:GetDatabase", "glue:GetTables", "glue:GetTable",
                                 "lakeformation:GetDataAccess"])
    database = _glue_database(ctx, glue)
    domain_id = _domain(ctx, dz, exec_role)
    project_id = _project(ctx, dz, domain_id)
    env_id, blueprint = _environment(ctx, dz, domain_id, project_id, user_role)

    source_name = ctx.unique_name("sim2real-dzds-src-")
    template = _template(domain_id, project_id, env_id, database, source_name, "orders tables")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-dzds-norole-"), template)
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"stack without a manage-access role ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by DataZone: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Source")
    got = handler_reason(reason, ctx.account, source_name)
    assert got == _NO_ACCESS_ROLE, f"handler reason {got!r}, expected {_NO_ACCESS_ROLE!r}"
    # The refusal was synchronous, so no source was ever made for a listing to race.
    leaked = _own_sources(dz, domain_id, project_id, source_name)
    assert leaked == [], f"the refused data source is listed: {leaked!r}"

    # Restore the one missing thing: the blueprint configuration now names the access role.
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint,
        enabledRegions=[ctx.region], manageAccessRoleArn=access_role,
    )
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-dzds-withrole-"), template)
    status = wait_stack(cf, good_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"identical template after the role was set ended {status!r}: "
        f"{decisive_rows(stack_events(cf, good_id))!r}"
    )
    source_id = stack_outputs(cf, good_id)["SourceId"]
    listed = until(lambda: _own_sources(dz, domain_id, project_id, source_name), bool)
    assert [(s["dataSourceId"], s["status"]) for s in listed] == [(source_id, "READY")], (
        f"after the role was set ListDataSources reads {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
