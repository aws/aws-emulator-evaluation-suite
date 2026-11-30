"""studio-notebook-snapshot-and-rollback-rejected-as-unsupported."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-snapshot-and-rollback-rejected-as-unsupported"
GROUP = "rejected-runtime-capability"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplicationSnapshot and RollbackApplication, FLINK-streaming-runtime features, refuse a
    ZEPPELIN-FLINK notebook with UnsupportedOperationException and leave its version and snapshots
    untouched; an ordinary update on it then succeeds as the positive control.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}})

    err = _error(lambda: kda.create_application_snapshot(
        ApplicationName=app, SnapshotName=ctx.unique_name("sim2real-snap-")))
    assert err["Code"] == "UnsupportedOperationException", (
        f"CreateApplicationSnapshot on a Studio notebook answered {err['Code']!r}, expected "
        f"'UnsupportedOperationException'"
    )
    expected = "This operation is not supported for RuntimeEnvironment ZEPPELIN-FLINK-3_0"
    assert err["Message"] == expected, (
        f"CreateApplicationSnapshot on a Studio notebook answered message {err['Message']!r}, "
        f"expected {expected!r}"
    )
    err = _error(lambda: kda.rollback_application(
        ApplicationName=app, CurrentApplicationVersionId=1))
    assert err["Code"] == "UnsupportedOperationException", (
        f"RollbackApplication on a Studio notebook answered {err['Code']!r}, expected "
        f"'UnsupportedOperationException'"
    )
    expected = (
        "RollbackApplication is not supported for application with runtime environment "
        "ZEPPELIN-FLINK-3_0."
    )
    assert err["Message"] == expected, (
        f"RollbackApplication on a Studio notebook answered message {err['Message']!r}, "
        f"expected {expected!r}"
    )
    detail = _describe(ctx, app)
    assert (detail["ApplicationVersionId"], detail["ApplicationStatus"]) == (1, "READY"), (
        f"the refusals moved the notebook to (version, status) "
        f"{(detail['ApplicationVersionId'], detail['ApplicationStatus'])!r}"
    )

    # Positive control: an ordinary update on the same notebook is accepted.
    ok = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": {"LogLevelUpdate": "ERROR"}}})["ApplicationDetail"]
    assert ok["ApplicationVersionId"] == 2, (
        f"the control update produced version {ok['ApplicationVersionId']!r}, expected 2"
    )


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The notebook execution role's inline policy, granting the services the notebook touches.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio Zeppelin-on-Flink notebook runtime.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _error(fn) -> dict:
    """The AWS error (``Code`` and ``Message``) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded where real AWS rejects it: {result!r}"[:600])


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role, with its cleanup registered."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-flk-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust)["Role"]["Arn"]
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
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A bounded retry of
    that one refusal is the sanctioned replacement for a blind sleep. The delete is registered as
    soon as the create returns, before any assertion can abort the check.
    """
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    deadline = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            detail = kda.create_application(**kwargs)["ApplicationDetail"]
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
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real flink studio notebook"})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, built from the target's own identity."""
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _catalog(ctx, db: str) -> dict:
    """The CatalogConfiguration block. A Studio notebook REQUIRES a resolvable Glue database: with
    the block omitted, CreateApplication resolves the database named `default`, so a check that
    omitted it would depend on whether this account happens to hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
