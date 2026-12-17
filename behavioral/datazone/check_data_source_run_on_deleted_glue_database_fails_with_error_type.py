"""data-source-run-on-deleted-glue-database-fails-with-error-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-source-run-on-deleted-glue-database-fails-with-error-type"
GROUP = "data-source-runs"
SERVICES = ["datazone"]

_NOT_FOUND = "ResourceNotFoundException"
# a role created moments ago is refused by DataZone until IAM has propagated it
_ROLE_NOT_READY = ("AccessDeniedException", "ValidationException")
_RUN_ACTIVE = ("REQUESTED", "RUNNING")

# identifier forms in the service model: a domain id, and every other DataZone id
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


def _shaped(value, form: re.Pattern, what: str) -> str:
    """``value`` when it has the model's identifier form, so an empty or constant id fails here."""
    shown = f"{len(value)} characters" if isinstance(value, str) else repr(value)
    assert isinstance(value, str) and form.fullmatch(value), (
        f"{what} id ({shown}) does not match {form.pattern}")
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, settled, what: str, budget_s: float):
    """Read until ``settled(value)``; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _NOT_FOUND:
            return True
        raise
    return False


def _with_fresh_role(call):
    """``call()`` retried with backoff while a new IAM role is not yet accepted (10 tries)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("the new role was never accepted")


def _role(ctx, iam, prefix: str, allow: list[str]) -> str:
    """A role the DataZone service principal of this account may assume, with an inline allow."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if allow:
        policy = {"Version": "2012-10-17",
                  "Statement": [{"Effect": "Allow", "Action": allow, "Resource": "*"}]}
        iam.put_role_policy(RoleName=name, PolicyName="catalog-read",
                            PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-read"),
            "NoSuchEntity"))
    return arn


def _database(ctx, glue) -> str:
    database = ctx.unique_name("sim2real-dzrun-db-").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    return database


def _catalog_with_table(ctx, glue) -> str:
    """A Glue database of this check's own holding one CSV table named ``shipments``."""
    database = _database(ctx, glue)
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "shipments",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "shipment_id", "Type": "string"},
                        {"Name": "weight_kg", "Type": "int"}],
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name="shipments"),
        "EntityNotFoundException"))
    return database


def _domain(ctx, dz, exec_role: str) -> str:
    domain_id = _shaped(_with_fresh_role(lambda: dz.create_domain(
        name=ctx.unique_name("sim2real-dzrun-"), domainExecutionRole=exec_role,
        tags={"sim2real": CHECK},
    ))["id"], _DOMAIN_ID, "the created domain's")

    def drop() -> None:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)

        def finished() -> bool:
            try:
                return dz.get_domain(identifier=domain_id)["status"] == "DELETED"
            except ClientError as exc:
                # a domain past its deletion answers not-found or a bare access denial
                if exc.response["Error"]["Code"] in (_NOT_FOUND, "AccessDeniedException"):
                    return True
                raise

        _wait_for(finished, bool, "domain deletion", 600.0)

    ctx.on_cleanup(_teardown(drop, _NOT_FOUND))
    status = _wait_for(lambda: dz.get_domain(identifier=domain_id)["status"],
                       lambda s: s != "CREATING", "domain creation", 300.0)
    assert status == "AVAILABLE", f"the domain settled {status!r}, expected 'AVAILABLE'"
    return domain_id


def _project(ctx, dz, domain_id: str) -> str:
    project_id = _shaped(_with_fresh_role(lambda: dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzrun-p-"),
    ))["id"], _ID, "the created project's")

    def drop() -> None:
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id,
                          skipDeletionCheck=True)
        _wait_for(lambda: _gone(lambda: dz.get_project(
            domainIdentifier=domain_id, identifier=project_id)), bool, "project deletion", 300.0)

    ctx.on_cleanup(_teardown(drop, _NOT_FOUND))
    return project_id


def _environment(ctx, dz, domain_id: str, project_id: str, user_role: str,
                 manage_role: str) -> str:
    """An ACTIVE environment of the managed CustomAwsService blueprint with a user role."""
    blueprints = [
        b for page in dz.get_paginator("list_environment_blueprints").paginate(
            domainIdentifier=domain_id, managed=True)
        for b in page["items"] if b["name"] == "CustomAwsService"
    ]
    assert len(blueprints) == 1, (
        f"{len(blueprints)} managed CustomAwsService blueprints listed, expected exactly one")
    blueprint_id = _shaped(blueprints[0]["id"], _ID, "the CustomAwsService blueprint's")
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id,
        enabledRegions=[ctx.region], manageAccessRoleArn=manage_role,
    )
    ctx.on_cleanup(_teardown(lambda: dz.delete_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id), _NOT_FOUND))
    env_id = _shaped(dz.create_environment(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        name=ctx.unique_name("sim2real-dzrun-e-"), environmentBlueprintIdentifier=blueprint_id,
        environmentAccountIdentifier=ctx.account, environmentAccountRegion=ctx.region,
    )["id"], _ID, "the created environment's")

    def drop() -> None:
        dz.delete_environment(domainIdentifier=domain_id, identifier=env_id)
        _wait_for(lambda: _gone(lambda: dz.get_environment(
            domainIdentifier=domain_id, identifier=env_id)), bool, "environment deletion", 300.0)

    ctx.on_cleanup(_teardown(drop, _NOT_FOUND))

    def status() -> str:
        return dz.get_environment(domainIdentifier=domain_id, identifier=env_id)["status"]

    settled = _wait_for(status, lambda s: s not in ("CREATING", "UPDATING"),
                        "environment creation", 300.0)
    assert settled == "DISABLED", f"the environment without a role settled {settled!r}"
    dz.associate_environment_role(domainIdentifier=domain_id, environmentIdentifier=env_id,
                                  environmentRoleArn=user_role)
    ctx.on_cleanup(_teardown(lambda: dz.disassociate_environment_role(
        domainIdentifier=domain_id, environmentIdentifier=env_id, environmentRoleArn=user_role),
        _NOT_FOUND))
    settled = _wait_for(status, lambda s: s not in ("DISABLED", "UPDATING"),
                        "environment role association", 300.0)
    assert settled == "ACTIVE", f"the environment with a role settled {settled!r}"
    return env_id


def _glue_source(ctx, dz, domain_id: str, project_id: str, env_id: str, database: str) -> str:
    """A ready on-demand Glue data source importing every table of ``database``."""
    source_id = _shaped(dz.create_data_source(
        domainIdentifier=domain_id, projectIdentifier=project_id, environmentIdentifier=env_id,
        name=ctx.unique_name("sim2real-dzrun-s-"), type="GLUE", enableSetting="ENABLED",
        publishOnImport=False, recommendation={"enableBusinessNameGeneration": False},
        configuration={"glueRunConfiguration": {"relationalFilterConfigurations": [{
            "databaseName": database,
            "filterExpressions": [{"type": "INCLUDE", "expression": "*"}],
        }]}},
    )["id"], _ID, "the created data source's")

    def drop() -> None:
        # imported inventory assets keep a data source from being deleted, so they go first
        for page in dz.get_paginator("list_data_source_runs").paginate(
                domainIdentifier=domain_id, dataSourceIdentifier=source_id):
            for run in page["items"]:
                for act in dz.get_paginator("list_data_source_run_activities").paginate(
                        domainIdentifier=domain_id, identifier=run["id"]):
                    for row in act["items"]:
                        if row.get("dataAssetId"):
                            _teardown(lambda a=row["dataAssetId"]: dz.delete_asset(
                                domainIdentifier=domain_id, identifier=a), _NOT_FOUND)()
        dz.delete_data_source(domainIdentifier=domain_id, identifier=source_id)
        _wait_for(lambda: _gone(lambda: dz.get_data_source(
            domainIdentifier=domain_id, identifier=source_id)), bool, "data source deletion", 300.0)

    ctx.on_cleanup(_teardown(drop, _NOT_FOUND))
    status = _wait_for(
        lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=source_id)["status"],
        lambda s: s != "CREATING", "data source creation", 180.0)
    assert status == "READY", f"the data source on {database!r} settled {status!r}"
    return source_id


def _finished_run(ctx, dz, domain_id: str, source_id: str) -> dict:
    run_id = _shaped(dz.start_data_source_run(
        domainIdentifier=domain_id, dataSourceIdentifier=source_id)["id"], _ID, "the started run's")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(30.0, min(600.0, left - 240.0))
    finished = _wait_for(
        lambda: dz.get_data_source_run(domainIdentifier=domain_id, identifier=run_id),
        lambda r: r["status"] not in _RUN_ACTIVE, "data source run", budget)
    assert finished["id"] == run_id, "GetDataSourceRun answered with another run's id"
    return finished


def _glue_absent(glue, database: str) -> bool:
    try:
        glue.get_database(Name=database)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return True
        raise
    return False


def _activities(dz, domain_id: str, run_id: str) -> list:
    return [row for page in dz.get_paginator("list_data_source_run_activities").paginate(
        domainIdentifier=domain_id, identifier=run_id) for row in page["items"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Glue data source run whose database was deleted ends FAILED with its error type and detail
    at errorMessage, imports nothing and is the source's last run, while a twin source on a live
    database in the same environment succeeds and imports its table.

    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/create-glue-data-source.html
    """
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    dz = ctx.client("datazone")
    catalog_read = ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTables", "glue:GetTable"]
    exec_role = _role(ctx, iam, "sim2real-dzrun-x-", [])
    user_role = _role(ctx, iam, "sim2real-dzrun-u-", catalog_read)
    manage_role = _role(ctx, iam, "sim2real-dzrun-m-",
                        catalog_read + ["lakeformation:GetDataAccess"])
    database = _catalog_with_table(ctx, glue)
    removed = _database(ctx, glue)

    domain_id = _domain(ctx, dz, exec_role)
    project_id = _project(ctx, dz, domain_id)
    env_id = _environment(ctx, dz, domain_id, project_id, user_role, manage_role)

    good_source = _glue_source(ctx, dz, domain_id, project_id, env_id, database)
    good = _finished_run(ctx, dz, domain_id, good_source)
    outcome = (good["status"], good.get("errorMessage"))
    assert outcome == ("SUCCESS", None), f"the run on the real database ended {outcome!r}"
    imported = sorted((a["database"], a["technicalName"], a["dataAssetStatus"])
                      for a in _activities(dz, domain_id, good["id"]))
    assert imported == [(database, "shipments", "SUCCEEDED_CREATED")], (
        f"the run on the real database recorded activities {imported!r}")

    bad_source = _glue_source(ctx, dz, domain_id, project_id, env_id, removed)
    glue.delete_database(Name=removed)
    assert _glue_absent(glue, removed), "the deleted Glue database still reads back"
    bad = _finished_run(ctx, dz, domain_id, bad_source)
    error = bad.get("errorMessage")
    assert (bad["status"], error) == ("FAILED", {
        "errorType": "VALIDATION_EXCEPTION",
        "errorDetail": (
            f"Make sure the provided Glue Catalog Database {removed} is correct. Amazon DataZone "
            "needs IAM or LakeFormation permissions to access your AWS Glue tables. Configure the "
            "dataAccessRole with appropriate permissions."),
    }), f"the run on the deleted database ended {bad['status']!r} with {error!r}"
    assert bad["dataSourceId"] == bad_source, "the failed run names another data source"
    rows = _activities(dz, domain_id, bad["id"])
    assert rows == [], f"the failed run recorded {len(rows)} activities, expected none"

    source = _wait_for(
        lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=bad_source),
        lambda s: s.get("lastRunStatus") not in (None,) + _RUN_ACTIVE,
        "the failed source's last run status", 120.0)
    assert (source["lastRunStatus"], source.get("lastRunErrorMessage")) == ("FAILED", error), (
        f"the failed source reads last run {source['lastRunStatus']!r} with "
        f"{source.get('lastRunErrorMessage')!r}")
    sibling = dz.get_data_source(domainIdentifier=domain_id, identifier=good_source)
    assert sibling.get("lastRunStatus") == "SUCCESS", (
        f"the twin source's last run reads {sibling.get('lastRunStatus')!r} after the failure")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
