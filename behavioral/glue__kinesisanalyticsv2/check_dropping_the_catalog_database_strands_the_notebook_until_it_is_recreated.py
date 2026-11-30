"""dropping-the-catalog-database-strands-the-notebook-until-it-is-recreated."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "dropping-the-catalog-database-strands-the-notebook-until-it-is-recreated"
GROUP = "rejected-reference"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Glue lets a Studio notebook's database be dropped; the notebook keeps the dangling ARN and
    every later UpdateApplication (even a log-level change) is refused with the version unchanged,
    until re-creating the database under the same name lets the identical update through.
    """
    kda = ctx.client("kinesisanalyticsv2")
    glue = ctx.client("glue")
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, db)}})

    def _log_update():
        return kda.update_application(
            ApplicationName=app, CurrentApplicationVersionId=1,
            ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
                "MonitoringConfigurationUpdate": {"LogLevelUpdate": "WARN"}}})

    glue.delete_database(Name=db)
    code, message = _error(lambda: glue.get_database(Name=db))
    assert code == "EntityNotFoundException", f"the dropped database still resolves: {code!r}"
    assert message == f"Database {db} not found.", (
        f"GetDatabase on the dropped database answered {message!r}"
    )
    detail = _describe(ctx, app)
    wired = _zeppelin(detail)["CatalogConfigurationDescription"][
        "GlueDataCatalogConfigurationDescription"]["DatabaseARN"]
    assert wired == _db_arn(ctx, db), f"after the drop the notebook describes catalog {wired!r}"

    code, message = _error(_log_update)
    assert code == "InvalidArgumentException", (
        f"a log-level update on a notebook whose database was dropped answered {code!r}, expected "
        f"'InvalidArgumentException'"
    )
    assert message == f"Cannot find database with name '{db}' in Glue Data Catalog", (
        f"the log-level update on the stranded notebook was refused with {message!r}"
    )
    detail = _describe(ctx, app)
    level = _zeppelin(detail)["MonitoringConfigurationDescription"]["LogLevel"]
    assert (detail["ApplicationVersionId"], level) == (1, "INFO"), (
        f"the refused update left (version, log level) {(detail['ApplicationVersionId'], level)!r}"
    )

    # Repair exactly the one broken thing, then the identical update is accepted.
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ok = _log_update()["ApplicationDetail"]
    assert ok["ApplicationVersionId"] == 2, (
        f"after re-creating {db!r} the update produced version {ok['ApplicationVersionId']!r}"
    )
    level = _zeppelin(_describe(ctx, app))["MonitoringConfigurationDescription"]["LogLevel"]
    assert level == "WARN", f"after the repair the log level is {level!r}"


# ===== helpers =====
#: The trust policy of the notebook's execution role.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The role's inline policy (`studio-access`).
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio runtime.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication; a notebook that
#: was never started is gone within seconds, and the wait fits the 60 s cleanup budget.
_DELETE_DEADLINE_S = 45


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where real AWS rejects it: {result!r}"[:600])


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role, with its cleanup registered."""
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
    """CreateApplication, retrying ONLY the refusal a role created seconds earlier gets
    ("... sufficient privileges to assume the role"), and registering the delete at once.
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
        time.sleep(2)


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


def _catalog(ctx, db: str) -> dict:
    """The CatalogConfiguration block. A Studio notebook REQUIRES a resolvable Glue database: with
    the block omitted, CreateApplication resolves `default`, which the account may not hold."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
