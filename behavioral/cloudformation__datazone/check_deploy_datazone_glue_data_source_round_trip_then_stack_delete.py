"""deploy-datazone-glue-data-source-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-glue-data-source-round-trip-then-stack-delete"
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


# ---- Check-specific: the DataZone estate the data source lives in, the template, run(). ----

_DZ_GONE = "ResourceNotFoundException"
_PERMISSION_LAG = ("AccessDeniedException", "ValidationException")
# The DataZone model's patterns for a domain id and for a project or data source id.
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_PLAIN_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


def _shaped(value, pattern, what: str) -> str:
    """``value``, asserted to be a string matching ``pattern`` in full where it is captured."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"{what} is not shaped like {pattern.pattern!r}: {type(value).__name__} of "
        f"length {len(value) if isinstance(value, str) else 'n/a'}"
    )
    return value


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
    _shaped(domain_id, _DOMAIN_ID, "CreateDomain id")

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
    _shaped(project_id, _PLAIN_ID, "CreateProject id")

    def remove() -> None:
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id)
        until(lambda: _absent(lambda: dz.get_project(domainIdentifier=domain_id,
                                                     identifier=project_id), _DZ_GONE),
              bool, timeout_s=300.0)

    ctx.on_cleanup(_undo(remove, _DZ_GONE))
    return project_id


def _environment(ctx, dz, domain_id: str, project_id: str, user_role: str,
                 access_role: str) -> str:
    """An ACTIVE environment of the managed CustomAwsService blueprint, which provisions nothing."""
    found = [b for b in paginate(dz, "list_environment_blueprints", "items",
                                 domainIdentifier=domain_id, managed=True)
             if b["name"] == "CustomAwsService"]
    assert len(found) == 1, f"managed CustomAwsService blueprints: {found!r}"
    blueprint = found[0]["id"]
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint,
        enabledRegions=[ctx.region], manageAccessRoleArn=access_role,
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
    return env_id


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


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's AWS::DataZone::DataSource reads back through DataZone with its template properties.

    Its Ref and GetAtt values match DataZone, an update changes the same source in place, and
    deleting the stack leaves DataZone reporting the source absent.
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
    env_id = _environment(ctx, dz, domain_id, project_id, user_role, access_role)

    source_name = ctx.unique_name("sim2real-dzds-src-")
    stack = ctx.unique_name("sim2real-dzds-stack-")
    stack_id = create_stack(ctx, cf, stack, _template(
        domain_id, project_id, env_id, database, source_name, "orders tables, first cut"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    events = stack_events(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus'], e.get('ResourceStatusReason')) for e in events if e['ResourceStatus'].endswith('FAILED')]!r}"
    )
    out = stack_outputs(cf, stack_id)
    source_id = _shaped(out.get("SourceId"), _PLAIN_ID, "GetAtt Id output")
    assert out["SourceRef"] == f"{domain_id}|{source_id}", (
        f"Ref {out['SourceRef']!r} is not '<domain id>|<GetAtt Id>' ({source_id!r})"
    )

    # The Ref's source id is found by an independent, paginated listing of the project.
    listed = until(
        lambda: [s for s in paginate(dz, "list_data_sources", "items", domainIdentifier=domain_id,
                                     projectIdentifier=project_id)
                 if s["dataSourceId"] == source_id], bool)
    assert [s["name"] for s in listed] == [source_name], f"ListDataSources rows {listed!r}"

    got = dz.get_data_source(domainIdentifier=domain_id, identifier=source_id)
    seen = {k: got.get(k) for k in ("id", "domainId", "projectId", "environmentId", "name",
                                    "description", "type", "enableSetting", "publishOnImport",
                                    "recommendation")}
    want = {"id": source_id, "domainId": domain_id, "projectId": project_id,
            "environmentId": env_id, "name": source_name,
            "description": "orders tables, first cut", "type": "GLUE",
            "enableSetting": "DISABLED", "publishOnImport": False,
            "recommendation": {"enableBusinessNameGeneration": False}}
    assert seen == want, f"GetDataSource read {seen!r}, expected {want!r}"
    glue_cfg = got["configuration"]["glueRunConfiguration"]
    filters = glue_cfg["relationalFilterConfigurations"]
    assert filters == [{"databaseName": database, "filterExpressions": [
        {"type": "INCLUDE", "expression": "orders*"}]}], f"filters read {filters!r}"
    # With no DataAccessRole in the template, the source reads Glue as the blueprint's access role.
    where = (glue_cfg.get("accountId"), glue_cfg.get("region"), glue_cfg.get("dataAccessRole"))
    matches = [a == b for a, b in zip(where, (ctx.account, ctx.region, access_role))]
    assert matches == [True, True, True], (
        f"glue run accountId/region/dataAccessRole equal this account, region and the "
        f"blueprint's manage-access role: {matches!r}"
    )
    gatts = (out["SourceDomainId"], out["SourceProjectId"], out["SourceEnvironmentId"],
             out["SourceStatus"])
    assert gatts == (domain_id, project_id, env_id, got["status"]), (
        f"GetAtt DomainId/ProjectId/EnvironmentId/Status {gatts!r}, DataZone reads "
        f"{(domain_id, project_id, env_id, got['status'])!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        domain_id, project_id, env_id, database, source_name, "orders tables, second cut"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    after = until(lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=source_id),
                  lambda r: r.get("description") == "orders tables, second cut")
    assert (after["id"], after["createdAt"]) == (source_id, got["createdAt"]), (
        f"update replaced the source: id {after['id']!r}, createdAt {after['createdAt']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=source_id),
                 timeout_s=300.0)
    try:
        gone = dz.get_data_source(domainIdentifier=domain_id, identifier=source_id)
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message") or ""
        # The message names the deleted id; the id is masked so the fixed text is what is graded.
        got = (err.get("Code"), source_id in message, message.replace(source_id, "<id>"))
        want = (_DZ_GONE, True, "The DataSource doesn't exist with dataSourceId=<id>.")
        assert got == want, f"GetDataSource after the stack delete: {got!r}, expected {want!r}"
    else:
        raise AssertionError(f"GetDataSource still answers after the stack delete: {gone!r}")
    remaining = until(
        lambda: [s["dataSourceId"] for s in paginate(dz, "list_data_sources", "items",
                                                     domainIdentifier=domain_id,
                                                     projectIdentifier=project_id)],
        lambda ids: source_id not in ids)
    assert source_id not in remaining, f"deleted source still listed among {len(remaining)} rows"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
