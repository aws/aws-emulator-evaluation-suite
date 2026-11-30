"""studio-catalog-update-repoints-the-notebook-to-a-second-database."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-catalog-update-repoints-the-notebook-to-a-second-database"
GROUP = "catalog-wiring"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A catalog update repoints the notebook to a second database, and both databases stay intact.

    The version advances by exactly one, the monitoring block beside the catalog is untouched, and
    Glue still resolves both the left and the newly wired database.
    """
    kda = ctx.client("kinesisanalyticsv2")
    glue = ctx.client("glue")
    role = _studio_role(ctx)
    first, second = _glue_db(ctx), _glue_db(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "MonitoringConfiguration": {"LogLevel": "INFO"},
                    "CatalogConfiguration": {"GlueDataCatalogConfiguration": {
                        "DatabaseARN": _db_arn(ctx, first)}}}})

    def _wired(detail: dict) -> str:
        return _zeppelin(detail)["CatalogConfigurationDescription"][
            "GlueDataCatalogConfigurationDescription"]["DatabaseARN"]

    assert _wired(_describe(ctx, app)) == _db_arn(ctx, first), (
        f"the notebook starts on {_wired(_describe(ctx, app))!r}, declared {_db_arn(ctx, first)!r}"
    )
    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
            "CatalogConfigurationUpdate": {"GlueDataCatalogConfigurationUpdate": {
                "DatabaseARNUpdate": _db_arn(ctx, second)}}}})["ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"one catalog update moved the version to {updated['ApplicationVersionId']!r}, expected 2"
    )
    detail = _describe(ctx, app)
    now = _wired(detail)
    assert now == _db_arn(ctx, second), f"after the update the catalog is {now!r}"
    assert detail["ApplicationVersionId"] == 2, f"the notebook is at {detail['ApplicationVersionId']!r}"
    level = _zeppelin(detail)["MonitoringConfigurationDescription"]["LogLevel"]
    assert level == "INFO", f"the catalog update changed the Zeppelin log level to {level!r}"
    for name in (first, second):
        got = glue.get_database(Name=name)["Database"]["Name"]
        assert got == name, f"Glue resolves {name!r} to {got!r}"


#: The trust policy the notebook's execution role needs, verbatim in shape.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy the role needs (`studio-access`), verbatim in shape.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio runtime this check pins.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication, held under the
#: suite's cleanup budget for this directory so a slow delete is recorded, never abandoned mid-poll.
_DELETE_DEADLINE_S = 50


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
    """CreateApplication, retrying ONLY the fresh-role refusal, and registering the delete.

    A role created seconds earlier is not yet assumable by the service, which answers
    `InvalidArgumentException: ... sufficient privileges to assume the role`; a bounded retry of
    that one refusal is the correct handling. The delete is registered as soon as the create
    returns, before any assertion can abort the check.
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
            raise AssertionError(
                f"application {name} still described after {_DELETE_DEADLINE_S}s of deletes"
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
    """The database ARN as Glue composes it, from the target's own identity."""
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
