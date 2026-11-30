"""studio-cloudwatch-logging-option-adds-and-removes-with-a-version-each."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-cloudwatch-logging-option-adds-and-removes-with-a-version-each"
GROUP = "studio-notebook"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Adding and removing a Studio notebook's CloudWatch logging option each mint the next version,
    the add's service-assigned option id is the handle the remove consumes, and removing it twice
    is refused.
    """
    kda = ctx.client("kinesisanalyticsv2")
    logs = ctx.client("logs")
    role = _studio_role(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}},
                Tags=[{"Key": "sim2real", "Value": CHECK}])

    group = "/aws/kinesis-analytics/" + ctx.unique_name("sim2real-scn-flk-")
    logs.create_log_group(logGroupName=group)
    ctx.on_cleanup(lambda: ctx.client("logs").delete_log_group(logGroupName=group))
    logs.create_log_stream(logGroupName=group, logStreamName="notebook")
    stream_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:log-stream:notebook"

    added = kda.add_application_cloud_watch_logging_option(
        ApplicationName=app, CurrentApplicationVersionId=1,
        CloudWatchLoggingOption={"LogStreamARN": stream_arn})
    assert added["ApplicationVersionId"] == 2, (
        f"adding a logging option moved the version to {added['ApplicationVersionId']!r}"
    )
    opts = added["CloudWatchLoggingOptionDescriptions"]
    assert len(opts) == 1 and opts[0]["LogStreamARN"] == stream_arn, (
        f"the add answered options {opts!r}, expected one for {stream_arn!r}"
    )
    option_id = opts[0]["CloudWatchLoggingOptionId"]
    assert option_id, f"the add minted no option id: {opts!r}"

    described = _describe(ctx, app).get("CloudWatchLoggingOptionDescriptions")
    assert described == opts, f"DescribeApplication reports options {described!r}, the add {opts!r}"

    removed = kda.delete_application_cloud_watch_logging_option(
        ApplicationName=app, CurrentApplicationVersionId=2, CloudWatchLoggingOptionId=option_id)
    assert removed["ApplicationVersionId"] == 3, (
        f"removing the option moved the version to {removed['ApplicationVersionId']!r}"
    )
    after = _describe(ctx, app)
    assert not after.get("CloudWatchLoggingOptionDescriptions"), (
        f"the removed option is still described: {after.get('CloudWatchLoggingOptionDescriptions')!r}"
    )
    assert after["ApplicationVersionId"] == 3, f"the notebook is at {after['ApplicationVersionId']!r}"

    err = _error(lambda: kda.delete_application_cloud_watch_logging_option(
        ApplicationName=app, CurrentApplicationVersionId=3, CloudWatchLoggingOptionId=option_id))
    assert err["Code"] == "InvalidArgumentException", (
        f"removing the already-removed option {option_id!r} answered {err['Code']!r}, expected "
        f"'InvalidArgumentException'"
    )
    expected = (
        "There are no CloudWatchLoggingOptions associated with the Application that you would "
        "like to Delete."
    )
    assert err["Message"] == expected, (
        f"removing the already-removed option {option_id!r} answered message "
        f"{err['Message']!r}, expected {expected!r}"
    )
    assert _describe(ctx, app)["ApplicationVersionId"] == 3, "the refused removal minted a version"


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


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}"[:900])
        time.sleep(interval_s)


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role."""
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
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A fixed sleep only
    hides this; a bounded retry of that one refusal handles it instead. The delete
    is registered as soon as the create returns, before any assertion can abort the check.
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
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real flink studio"})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The Glue database ARN, composed from the target's own region and account."""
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
    the block omitted, CreateApplication resolves the database named `default`, so a check that
    omitted it would depend on whether the account holds one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
