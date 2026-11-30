"""studio-catalog-database-arn-round-trips-and-resolves-in-glue."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-catalog-database-arn-round-trips-and-resolves-in-glue"
GROUP = "catalog-wiring"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The notebook's declared Glue catalog ARN round-trips through DescribeApplication and resolves
    in GetDatabase to that database in the caller's own catalog, and the LogLevel and parallelism
    configured alongside it read back unchanged.
    """
    glue = ctx.client("glue")
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    arn = _db_arn(ctx, db)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={
                    "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
                        "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                        "AutoScalingEnabled": False}},
                    "ZeppelinApplicationConfiguration": {
                        "MonitoringConfiguration": {"LogLevel": "INFO"},
                        "CatalogConfiguration": {"GlueDataCatalogConfiguration": {
                            "DatabaseARN": arn}}}})

    detail = _describe(ctx, app)
    zep = _zeppelin(detail)
    cat = zep.get("CatalogConfigurationDescription") or {}
    got = (cat.get("GlueDataCatalogConfigurationDescription") or {}).get("DatabaseARN")
    assert got == arn, f"declared catalog database {arn!r}, the notebook describes {got!r}"

    # The stored reference resolves: parse it structurally and look the database up.
    parts = got.split(":", 5)
    assert parts[:3] == ["arn", "aws", "glue"] and parts[3] == ctx.region, (
        f"the catalog ARN {got!r} is not a Glue ARN in {ctx.region!r}"
    )
    assert parts[4] == ctx.account, f"the catalog ARN {got!r} names another account"
    kind, _, name = parts[5].partition("/")
    assert (kind, name) == ("database", db), f"the catalog ARN resource is {parts[5]!r}"
    found = glue.get_database(Name=name)["Database"]
    assert found["Name"] == db, f"Glue resolves {name!r} to {found['Name']!r}"
    assert found.get("CatalogId") == ctx.account, (
        f"the database lives in catalog {found.get('CatalogId')!r}, not this account's"
    )

    level = zep["MonitoringConfigurationDescription"]["LogLevel"]
    assert level == "INFO", f"declared LogLevel INFO alongside the catalog, described {level!r}"
    par = detail["ApplicationConfigurationDescription"]["FlinkApplicationConfigurationDescription"][
        "ParallelismConfigurationDescription"]
    got_par = {k: par.get(k) for k in ("ConfigurationType", "Parallelism", "ParallelismPerKPU",
                                        "AutoScalingEnabled")}
    want_par = {"ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
                "AutoScalingEnabled": False}
    assert got_par == want_par, f"declared parallelism {want_par!r}, described {got_par!r}"


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication; a notebook that
#: was never started is gone within seconds, and the wait fits the 60 s cleanup budget.
_DELETE_DEADLINE_S = 45


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-flk-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="studio-access", PolicyDocument=policy)
    return arn


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _create_app(ctx, **kwargs) -> dict:
    """CreateApplication, retrying ONLY the fresh-role refusal, and registering the delete.

    A role created seconds earlier is not yet assumable by the service, which answers
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A fixed
    `sleep 15` would hide this; a bounded retry of that one refusal replaces it. The delete
    is registered as soon as the create returns, before any assertion can abort the check.
    """
    from botocore.exceptions import ClientError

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


def _app_gone(ctx, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "ResourceNotFoundException"
    return False


def _delete_app(ctx, name: str) -> bool:
    """Delete the application and wait for DescribeApplication to stop answering. True when gone."""
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    try:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    if detail["ApplicationStatus"] != "DELETING":
        kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        if _app_gone(ctx, name):
            return True
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"application {name} still described after {_DELETE_DEADLINE_S}s"
            )
        time.sleep(3)


def _glue_db(ctx) -> str:
    """A Glue database under a minted name, with its delete registered. Returns the name."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_scn_flk_db_")
    glue.create_database(
        DatabaseInput={"Name": name, "Description": "sim2real flink studio"},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own region and account."""
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _zeppelin(detail: dict) -> dict:
    """The Zeppelin configuration description, failing loudly when the block is missing."""
    cfg = detail.get("ApplicationConfigurationDescription") or {}
    assert "ZeppelinApplicationConfigurationDescription" in cfg, (
        f"a Studio application describes no ZeppelinApplicationConfigurationDescription; "
        f"configuration keys are {sorted(cfg)!r}"
    )
    return cfg["ZeppelinApplicationConfigurationDescription"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
