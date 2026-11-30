"""studio-notebook-version-history-reads-rejected-as-unsupported."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-version-history-reads-rejected-as-unsupported"
GROUP = "rejected-runtime-capability"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeApplicationVersion and ListApplicationVersions refuse a Studio notebook, not a Flink app.

    Version history is a FLINK-runtime feature: a ZEPPELIN-FLINK notebook answers both reads
    UnsupportedOperationException, while the same reads on a FLINK streaming app succeed.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    studio = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=studio, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}})
    kda.update_application(
        ApplicationName=studio, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": {"LogLevelUpdate": "WARN"}}})
    version = _describe(ctx, studio)["ApplicationVersionId"]
    assert version == 2, f"the notebook is at version {version!r} after one update, expected 2"

    got = _error(lambda: kda.describe_application_version(
        ApplicationName=studio, ApplicationVersionId=1))
    expected = ("UnsupportedOperationException",
                f"DescribeApplicationVersion is not supported for applications with runtime "
                f"environment {_RUNTIME}.")
    assert got == expected, (
        f"DescribeApplicationVersion on a Studio notebook answered {got!r}, expected {expected!r}"
    )
    got = _error(lambda: kda.list_application_versions(ApplicationName=studio))
    expected = ("UnsupportedOperationException",
                f"ListApplicationVersions is not supported for applications with runtime "
                f"environment {_RUNTIME}.")
    assert got == expected, (
        f"ListApplicationVersions on a Studio notebook answered {got!r}, expected {expected!r}"
    )

    # Positive control: the same two reads on a FLINK streaming app succeed.
    flink = ctx.unique_name("sim2real-scn-flk-stream-")
    _create_app(ctx, ApplicationName=flink, RuntimeEnvironment="FLINK-1_18",
                ApplicationMode="STREAMING", ServiceExecutionRole=role)
    rows = kda.list_application_versions(ApplicationName=flink)["ApplicationVersionSummaries"]
    got = [(r["ApplicationVersionId"], r["ApplicationStatus"]) for r in rows]
    assert got == [(1, "READY")], f"the Flink control lists versions {got!r}"
    v1 = kda.describe_application_version(ApplicationName=flink, ApplicationVersionId=1)[
        "ApplicationVersionDetail"]
    assert (v1["ApplicationName"], v1["ApplicationVersionId"]) == (flink, 1), (
        f"the Flink control's version 1 describes {(v1['ApplicationName'], v1['ApplicationVersionId'])!r}"
    )


#: The trust policy granting the notebook's execution role to kinesisanalytics.amazonaws.com.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy attached to the execution role as `studio-access`.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio (Zeppelin-on-Flink) runtime this check exercises.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _error(fn) -> tuple[str, str]:
    """The AWS ``(Code, Message)`` fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
    """The notebook's execution role, with its cleanup registered."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-flk-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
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
    that one refusal is the sanctioned response. The delete is registered as soon as the create
    returns, before any assertion can abort the check.
    """
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    kwargs.setdefault("Tags", [{"Key": "sim2real", "Value": CHECK}])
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


def _delete_app(ctx, name: str) -> None:
    """Delete the application and wait for DescribeApplication to stop answering, or raise."""
    from botocore.exceptions import ClientError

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
        if _app_gone(ctx, name):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"application {name} still described after {_DELETE_DEADLINE_S}s"
            )
        time.sleep(3)


def _glue_db(ctx) -> str:
    """A Glue database under a minted name, with its delete registered. Returns the name."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_scn_flk_db_")
    glue.create_database(
        DatabaseInput={"Name": name, "Description": "sim2real kinesis analytics studio flink"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own identity."""
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _catalog(ctx, db: str) -> dict:
    """The CatalogConfiguration block naming the Glue database. A Studio notebook REQUIRES a
    resolvable Glue database: with the block omitted, CreateApplication resolves the database
    named `default`, so a check that omitted it would depend on whether this account happens to
    hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
