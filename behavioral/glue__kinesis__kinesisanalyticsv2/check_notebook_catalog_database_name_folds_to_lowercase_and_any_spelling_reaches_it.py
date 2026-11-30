"""notebook-catalog-database-name-folds-to-lowercase-and-any-spelling-reaches-it."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notebook-catalog-database-name-folds-to-lowercase-and-any-spelling-reaches-it"
GROUP = "catalog-wiring"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A catalog database created with a mixed-case name is stored lowercased, a Studio notebook
    wired to that name resolves it, a stream table created through any case spelling lands in it,
    and a second database differing only in case is AlreadyExists: notebook SQL is case-insensitive.
    """
    glue = ctx.client("glue")
    stored = ctx.unique_name("sim2real_flk_db_").replace("-", "_").lower()
    mixed = stored.replace("sim2real_flk_db_", "Sim2Real_Flk_DB_", 1)
    glue.create_database(DatabaseInput={"Name": mixed}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=stored), "EntityNotFoundException"))

    for spelling in (mixed, stored, stored.upper()):
        got = glue.get_database(Name=spelling)["Database"]["Name"]
        assert got == stored, f"GetDatabase({spelling!r}) resolved {got!r}, expected {stored!r}"

    role = _studio_role(ctx)
    app = ctx.unique_name("sim2real-flk-case-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": {"GlueDataCatalogConfiguration": {
                        "DatabaseARN": f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{stored}"}}}})
    wired = _zeppelin(_describe(ctx, app))["CatalogConfigurationDescription"][
        "GlueDataCatalogConfigurationDescription"]["DatabaseARN"].rsplit(":database/", 1)[1]
    assert wired == stored, f"the notebook is wired to {wired!r}, expected {stored!r}"

    glue.create_table(DatabaseName=stored.upper(), TableInput={
        "Name": "ticks", "TableType": "EXTERNAL_TABLE",
        "Parameters": {"flink.connector": "kinesis", "flink.stream": "ticks-source"},
        "StorageDescriptor": {"Columns": [{"Name": "ticker", "Type": "string"}]}})
    table = glue.get_table(DatabaseName=wired, Name="ticks")["Table"]
    assert table["DatabaseName"] == stored, (
        f"a table created through {stored.upper()!r} is filed under {table['DatabaseName']!r}"
    )
    listed = [t["Name"] for page in glue.get_paginator("get_tables").paginate(DatabaseName=mixed)
              for t in page["TableList"]]
    assert listed == ["ticks"], f"the notebook's database lists {listed!r}, expected ['ticks']"

    want = ("AlreadyExistsException", "Database already exists.")
    got = _error(lambda: glue.create_database(DatabaseInput={"Name": stored.upper()}))
    assert got == want, f"a database differing only in case returned {got!r}, expected {want!r}"
    dbs = [d["Name"] for page in glue.get_paginator("get_databases").paginate()
           for d in page["DatabaseList"] if d["Name"].lower() == stored]
    assert dbs == [stored], f"the catalog holds {len(dbs)} databases of this name, expected 1"


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["glue:*", "logs:*"], "Resource": "*"}],
})
_RUNTIME = "ZEPPELIN-FLINK-3_0"
#: Bound on the retry of the one refusal a not-yet-assumable fresh role produces.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _studio_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flk-case-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="studio-access", PolicyDocument=_STUDIO_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="studio-access"),
                             "NoSuchEntity"))
    return arn


def _create_app(ctx, **kwargs) -> dict:
    """CreateApplication, retrying only the fresh-role refusal; the delete is registered at once."""
    kda = ctx.client("kinesisanalyticsv2")
    deadline = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            detail = kda.create_application(
                Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(5)
            continue
        ctx.on_cleanup(lambda n=kwargs["ApplicationName"]: _delete_app(ctx, n))
        return detail


def _delete_app(ctx, name: str) -> None:
    """Delete the application and wait until DescribeApplication stops answering; raise if not."""
    kda = ctx.client("kinesisanalyticsv2")
    try:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if detail["ApplicationStatus"] != "DELETING":
        kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still described {_DELETE_DEADLINE_S}s after delete")
        time.sleep(3)


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _zeppelin(detail: dict) -> dict:
    cfg = detail.get("ApplicationConfigurationDescription") or {}
    assert "ZeppelinApplicationConfigurationDescription" in cfg, (
        f"a Studio application describes no Zeppelin configuration; keys are {sorted(cfg)!r}"
    )
    return cfg["ZeppelinApplicationConfigurationDescription"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
