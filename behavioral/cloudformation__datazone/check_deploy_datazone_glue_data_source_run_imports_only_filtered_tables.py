"""deploy-datazone-glue-data-source-run-imports-only-filtered-tables."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-datazone-glue-data-source-run-imports-only-filtered-tables"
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
        # The run's imported assets stay in the project inventory; they go with the project.
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id,
                          skipDeletionCheck=True)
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


def _glue_table(ctx, glue, database: str, table: str) -> None:
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "order_id", "Type": "string"},
                        {"Name": "amount", "Type": "double"}],
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_undo(lambda: glue.delete_table(DatabaseName=database, Name=table),
                         "EntityNotFoundException"))


def _delete_run_assets(dz, domain_id: str, run_id: str) -> None:
    """Delete every asset the data source run created; one already gone is fine."""
    for activity in paginate(dz, "list_data_source_run_activities", "items",
                             domainIdentifier=domain_id, identifier=run_id):
        if activity.get("dataAssetId"):
            _undo(lambda aid=activity["dataAssetId"]: dz.delete_asset(
                domainIdentifier=domain_id, identifier=aid), _DZ_GONE)()


def _template(domain_id, project_id, env_id, database, name, description):
    source = {"Type": "AWS::DataZone::DataSource", "Properties": {
        "DomainIdentifier": domain_id,
        "ProjectIdentifier": project_id,
        "EnvironmentIdentifier": env_id,
        "Name": name,
        "Description": description,
        "Type": "GLUE",
        "EnableSetting": "ENABLED",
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A stack's Glue DataZone data source, when run, imports only the tables its filter includes.

    The run succeeds, adds one asset per matching table and none for the rest, and each asset reads
    back in the source's project under the table's name.
    """
    cf = ctx.client("cloudformation")
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    glue = ctx.client("glue")

    exec_role = _service_role(ctx, iam, "sim2real-dzds-exec-", None)
    user_role = _service_role(ctx, iam, "sim2real-dzds-user-",
                              ["glue:GetDatabase", "glue:GetTables", "glue:GetTable"])
    access_role = _service_role(ctx, iam, "sim2real-dzds-access-",
                                ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTables",
                                 "glue:GetTable", "lakeformation:GetDataAccess"])
    database = _glue_database(ctx, glue)
    included = ["orders_daily", "orders_monthly"]
    for table in included + ["customers"]:
        _glue_table(ctx, glue, database, table)
    domain_id = _domain(ctx, dz, exec_role)
    project_id = _project(ctx, dz, domain_id)
    env_id = _environment(ctx, dz, domain_id, project_id, user_role, access_role)

    source_name = ctx.unique_name("sim2real-dzds-src-")
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-dzds-stack-"), _template(
        domain_id, project_id, env_id, database, source_name, "orders tables only"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    source_id = stack_outputs(cf, stack_id)["SourceId"]

    run_id = dz.start_data_source_run(domainIdentifier=domain_id,
                                      dataSourceIdentifier=source_id)["id"]
    # DataZone refuses to delete a data source that still owns inventory assets, so the assets
    # this run imports are deleted before the stack's delete runs.
    ctx.on_cleanup(lambda rid=run_id: _delete_run_assets(dz, domain_id, rid))
    finished = until(
        lambda: dz.get_data_source_run(domainIdentifier=domain_id, identifier=run_id),
        lambda r: r["status"] not in ("REQUESTED", "RUNNING"), timeout_s=600.0)
    outcome = (finished["status"], finished.get("errorMessage"))
    assert outcome == ("SUCCESS", None), f"data source run ended {outcome!r}"
    assert finished["dataSourceId"] == source_id, "the run does not belong to the deployed source"
    stats = finished.get("runStatisticsForAssets", {})
    assert stats.get("added") == len(included), (
        f"run asset statistics {stats!r}, expected {len(included)} added"
    )

    activities = paginate(dz, "list_data_source_run_activities", "items",
                          domainIdentifier=domain_id, identifier=run_id)
    rows = sorted((a["database"], a["technicalName"], a["dataAssetStatus"]) for a in activities)
    want = [(database, t, "SUCCEEDED_CREATED") for t in included]
    assert rows == want, f"run activities {rows!r}, expected {want!r}"

    for activity in activities:
        asset = dz.get_asset(domainIdentifier=domain_id, identifier=activity["dataAssetId"])
        got = (asset["name"], asset["owningProjectId"])
        assert got == (activity["technicalName"], project_id), (
            f"imported asset reads name/owning project {got!r}, expected "
            f"{(activity['technicalName'], project_id)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
