"""studio-maven-connector-artifact-round-trips-through-an-update."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-maven-connector-artifact-round-trips-through-an-update"
GROUP = "studio-notebook"
SERVICES = ["kinesisanalyticsv2"]

#: The Flink SQL Kinesis connector a notebook needs to `CREATE TABLE ... WITH ('connector' =
#: 'kinesis')` against the scenario's stream, as a Maven reference.
_CONNECTOR = {"GroupId": "org.apache.flink", "ArtifactId": "flink-sql-connector-kinesis",
              "Version": "1.15.4"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Maven DEPENDENCY_JAR added by update round-trips as a list of one typed artifact.

    The update mints version 2 and leaves the catalog wiring alone; before it the key is
    ABSENT, not an empty list.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, db)}})
    before = _zeppelin(_describe(ctx, app))
    assert "CustomArtifactsConfigurationDescription" not in before, (
        f"a notebook with no artifacts describes "
        f"{before['CustomArtifactsConfigurationDescription']!r}; the key must be absent"
    )

    updated = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
            "CustomArtifactsConfigurationUpdate": [
                {"ArtifactType": "DEPENDENCY_JAR", "MavenReference": dict(_CONNECTOR)}]}})[
        "ApplicationDetail"]
    assert updated["ApplicationVersionId"] == 2, (
        f"adding one artifact moved the version to {updated['ApplicationVersionId']!r}"
    )

    zep = _zeppelin(_describe(ctx, app))
    arts = zep.get("CustomArtifactsConfigurationDescription")
    assert isinstance(arts, list) and len(arts) == 1, (
        f"expected a list of one artifact, the notebook describes {arts!r}"
    )
    art = arts[0]
    assert art.get("ArtifactType") == "DEPENDENCY_JAR", f"the artifact's type is {art!r}"
    assert art.get("MavenReferenceDescription") == _CONNECTOR, (
        f"declared Maven coordinates {_CONNECTOR!r}, described {art.get('MavenReferenceDescription')!r}"
    )
    assert "S3ContentLocationDescription" not in art, (
        f"a Maven artifact describes an S3 location {art['S3ContentLocationDescription']!r}"
    )
    wired = zep["CatalogConfigurationDescription"]["GlueDataCatalogConfigurationDescription"][
        "DatabaseARN"]
    assert wired == _db_arn(ctx, db), f"the artifact update moved the catalog to {wired!r}"


#: The trust policy the notebook's execution role needs to let the service assume it.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy (`studio-access`) granting the role what a Studio notebook needs.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio runtime this check targets.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _error_code(fn) -> str:
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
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
    that one refusal stands in for a sleep. The delete is registered as soon as the create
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
        DatabaseInput={"Name": name, "Description": "sim2real flink studio notebook catalog"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own account and region."""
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
    """The CatalogConfiguration block a Studio notebook requires: a resolvable Glue database.

    With the block omitted, CreateApplication resolves the database named `default`, so a check
    that omitted it would depend on whether this account happens to hold one.
    """
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
