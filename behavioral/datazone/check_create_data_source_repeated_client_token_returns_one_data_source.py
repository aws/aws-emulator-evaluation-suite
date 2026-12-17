"""create-data-source-repeated-client-token-returns-one-data-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-source-repeated-client-token-returns-one-data-source"
GROUP = "idempotency"
SERVICES = ["datazone"]


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone_or_deleted(read, label, budget_s=180.0):
    """Poll ``read()`` (a status) until DELETED or ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {status!r} {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_domain_and_wait(dz, domain_id, budget_s=300.0):
    """Cascade-delete the domain, then poll the domain list until it no longer names it."""
    try:
        dz.delete_domain(identifier=domain_id, cascadeDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while domain_id in _live_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still listed {budget_s:.0f}s after its delete")
        time.sleep(2)


def _live_domain_ids(dz):
    return {
        d["id"]
        for page in dz.get_paginator("list_domains").paginate()
        for d in page["items"]
        if d["status"] != "DELETED"
    }


def _after_domains(dz, owned, undo, budget_s=120.0):
    """Run ``undo`` only once no domain in ``owned`` is listed, so nothing still using it remains."""
    deadline = time.monotonic() + budget_s
    while set(owned) & _live_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError("a domain using this dependency is still listed; it is kept")
        time.sleep(2)
    undo()


def _role(ctx, iam, dz, owned, prefix, statements=None):
    """A role DataZone may assume, with an optional inline policy.

    Both are removed only once every domain in ``owned`` is gone.
    """
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: _after_domains(dz, owned, lambda: iam.delete_role(RoleName=name)),
        "NoSuchEntity",
    ))
    if statements:
        iam.put_role_policy(
            RoleName=name, PolicyName="catalog-read",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(_teardown(
            lambda: _after_domains(dz, owned, lambda: iam.delete_role_policy(
                RoleName=name, PolicyName="catalog-read")),
            "NoSuchEntity",
        ))
    return arn


def _glue_environment(ctx, dz, iam, glue, prefix):
    """Own Glue database, domain, project and custom-service environment for a GLUE data source.

    Returns (domain_id, project_id, environment_id, database_name).
    """
    database = ctx.unique_name(prefix.replace("-", "_")).lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    owned = []
    ctx.on_cleanup(_teardown(
        lambda: _after_domains(dz, owned, lambda: glue.delete_database(Name=database)),
        "EntityNotFoundException",
    ))
    read_db = [{
        "Effect": "Allow",
        "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
                   "glue:GetPartitions", "glue:SearchTables"],
        "Resource": "*",
    }]
    env_role = _role(ctx, iam, dz, owned, f"{prefix}env-", read_db)
    access_role = _role(ctx, iam, dz, owned, f"{prefix}acc-", read_db)
    exec_role = _role(ctx, iam, dz, owned, f"{prefix}exec-")

    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=ctx.unique_name(prefix), domainExecutionRole=exec_role,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # a new role is refused until IAM has propagated it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    domain_id = created["id"]
    owned.append(domain_id)
    ctx.on_cleanup(lambda: _delete_domain_and_wait(dz, domain_id))
    assert re.fullmatch(r"dzd[-_][a-zA-Z0-9_-]{1,36}", domain_id), f"domain id shape: {domain_id!r}"
    deadline = time.monotonic() + 300
    while dz.get_domain(identifier=domain_id)["status"] != "AVAILABLE":
        if time.monotonic() > deadline:
            raise AssertionError("domain did not reach AVAILABLE within 300s")
        time.sleep(2)

    blueprints = [
        b
        for page in dz.get_paginator("list_environment_blueprints").paginate(
            domainIdentifier=domain_id, managed=True)
        for b in page["items"]
        if b["name"] == "CustomAwsService"
    ]
    assert len(blueprints) == 1, f"managed CustomAwsService blueprints: {len(blueprints)}"
    blueprint_id = blueprints[0]["id"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", blueprint_id), f"blueprint id shape: {blueprint_id!r}"
    dz.put_environment_blueprint_configuration(
        domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id,
        enabledRegions=[ctx.region], manageAccessRoleArn=access_role,
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_environment_blueprint_configuration(
            domainIdentifier=domain_id, environmentBlueprintIdentifier=blueprint_id),
        "ResourceNotFoundException",
    ))

    project_id = dz.create_project(domainIdentifier=domain_id, name=ctx.unique_name(prefix))["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", project_id), f"project id shape: {project_id!r}"

    env_id = dz.create_environment(
        domainIdentifier=domain_id, projectIdentifier=project_id,
        name=ctx.unique_name(prefix), environmentBlueprintIdentifier=blueprint_id,
        environmentAccountIdentifier=ctx.account, environmentAccountRegion=ctx.region,
    )["id"]

    def _delete_environment():
        dz.delete_environment(domainIdentifier=domain_id, identifier=env_id)
        _gone_or_deleted(
            lambda: dz.get_environment(domainIdentifier=domain_id, identifier=env_id)["status"],
            "environment",
        )

    ctx.on_cleanup(_teardown(_delete_environment, "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", env_id), f"environment id shape: {env_id!r}"
    dz.associate_environment_role(
        domainIdentifier=domain_id, environmentIdentifier=env_id, environmentRoleArn=env_role
    )
    return domain_id, project_id, env_id, database


def _delete_data_source(dz, domain_id, data_source_id, budget_s=120.0):
    """Let a data source finish creating, delete it, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    while dz.get_data_source(domainIdentifier=domain_id, identifier=data_source_id)["status"] in (
        "CREATING", "UPDATING", "RUNNING"
    ):
        if time.monotonic() > deadline:
            raise AssertionError(f"data source still busy {budget_s:.0f}s into its teardown")
        time.sleep(2)
    dz.delete_data_source(domainIdentifier=domain_id, identifier=data_source_id)
    _gone_or_deleted(
        lambda: dz.get_data_source(domainIdentifier=domain_id, identifier=data_source_id)["status"],
        "data source",
    )


def _ready(dz, domain_id, data_source_id, budget_s=120.0):
    """Poll GetDataSource until the data source leaves CREATING; it must be READY."""
    deadline = time.monotonic() + budget_s
    while True:
        got = dz.get_data_source(domainIdentifier=domain_id, identifier=data_source_id)
        if got["status"] != "CREATING":
            assert got["status"] == "READY", f"data source settled as {got['status']!r}"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"data source still CREATING after {budget_s:.0f}s")
        time.sleep(2)


def _listed(dz, domain_id, project_id, name):
    return [
        item
        for page in dz.get_paginator("list_data_sources").paginate(
            domainIdentifier=domain_id, projectIdentifier=project_id, name=name)
        for item in page["items"]
        if item["name"] == name
    ]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDataSource sent twice with one client token and the same body answers the same data
    source both times, and the project lists exactly one data source of that name."""
    dz = ctx.client("datazone")
    domain_id, project_id, env_id, database = _glue_environment(
        ctx, dz, ctx.client("iam"), ctx.client("glue"), "sim2real-dzci-"
    )

    name = ctx.unique_name("sim2real-dzci-source-")
    request = {
        "domainIdentifier": domain_id,
        "projectIdentifier": project_id,
        "environmentIdentifier": env_id,
        "name": name,
        "type": "GLUE",
        "enableSetting": "DISABLED",
        "publishOnImport": False,
        "clientToken": ctx.unique_name("ds-token-"),
        "configuration": {"glueRunConfiguration": {
            "relationalFilterConfigurations": [{"databaseName": database}]}},
    }
    first = dz.create_data_source(**request)
    first_id = first["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_data_source(dz, domain_id, first_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", first_id), f"data source id shape: {first_id!r}"

    second = dz.create_data_source(**request)
    second_id = second["id"]
    if second_id != first_id:
        ctx.on_cleanup(_teardown(lambda: _delete_data_source(dz, domain_id, second_id),
                                 "ResourceNotFoundException"))
    assert second_id == first_id, (
        f"the repeated request created another data source: {second_id!r} != {first_id!r}"
    )

    got = _ready(dz, domain_id, first_id)
    read = (got.get("name"), got.get("environmentId"), got.get("projectId"), got.get("enableSetting"))
    assert read == (name, env_id, project_id, "DISABLED"), f"GetDataSource read {read!r}"

    deadline = time.monotonic() + 60
    while True:
        listed = _listed(dz, domain_id, project_id, name)
        if listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("ListDataSources never listed the created data source")
        time.sleep(2)
    assert [i["dataSourceId"] for i in listed] == [first_id], (
        f"data sources named after the request: {[i['dataSourceId'] for i in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
