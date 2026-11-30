"""studio-notebook-describes-a-zeppelin-flink-runtime-in-interactive-mode."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-describes-a-zeppelin-flink-runtime-in-interactive-mode"
GROUP = "studio-notebook"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Studio notebook settles READY as a ZEPPELIN-FLINK-3_0, INTERACTIVE, version-1 application,
    with its declared Glue catalog wired in, and ListApplications agrees with DescribeApplication.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")

    created = _create_app(
        ctx,
        ApplicationName=app,
        RuntimeEnvironment=_RUNTIME,
        ApplicationMode="INTERACTIVE",
        ServiceExecutionRole=role,
        ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
            "CatalogConfiguration": _catalog(ctx, db)}},
    )
    assert created["ApplicationName"] == app, (
        f"CreateApplication answered for {created['ApplicationName']!r}, not {app!r}"
    )

    detail = _poll(lambda: _describe(ctx, app), lambda d: d["ApplicationStatus"] == "READY",
                   timeout_s=120.0, interval_s=3.0, description=f"{app} settles READY")
    runtime = detail["RuntimeEnvironment"]
    assert runtime.startswith("ZEPPELIN-FLINK"), (
        f"the notebook describes runtime {runtime!r}; a Studio notebook is a ZEPPELIN-FLINK-* runtime"
    )
    assert runtime == _RUNTIME, f"declared {_RUNTIME!r}, DescribeApplication reports {runtime!r}"
    assert detail["ApplicationMode"] == "INTERACTIVE", (
        f"declared INTERACTIVE, DescribeApplication reports {detail.get('ApplicationMode')!r}"
    )
    assert detail["ApplicationVersionId"] == 1, (
        f"a never-updated notebook is at version {detail['ApplicationVersionId']!r}, expected 1"
    )
    assert detail["ServiceExecutionRole"] == role, (
        f"declared role {role!r}, described {detail.get('ServiceExecutionRole')!r}"
    )
    arn = detail["ApplicationARN"]
    assert arn.endswith(f":application/{app}"), f"ApplicationARN {arn!r} does not name {app!r}"
    wired = _zeppelin(detail)["CatalogConfigurationDescription"][
        "GlueDataCatalogConfigurationDescription"]["DatabaseARN"]
    assert wired == _db_arn(ctx, db), f"declared catalog {_db_arn(ctx, db)!r}, described {wired!r}"

    rows = []
    kwargs: dict = {}
    while True:
        page = kda.list_applications(**kwargs)
        rows.extend(r for r in page["ApplicationSummaries"] if r["ApplicationName"] == app)
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    assert len(rows) == 1, f"ListApplications holds {len(rows)} rows named {app!r}: {rows!r}"
    row = rows[0]
    got = (row.get("RuntimeEnvironment"), row.get("ApplicationMode"), row.get("ApplicationARN"))
    assert got == (_RUNTIME, "INTERACTIVE", arn), (
        f"ListApplications reports (runtime, mode, arn) {got!r}; DescribeApplication says "
        f"{(_RUNTIME, 'INTERACTIVE', arn)!r}"
    )


#: The trust policy a Studio notebook's execution role needs.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy (`studio-access`) granting the role access to the services it drives.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio notebook runtime this check creates and asserts.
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
    that one refusal is the correct handling; everything else raises immediately. The delete is
    registered as soon as the create returns, before any assertion can abort the check.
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


def _delete_app(ctx, name: str) -> None:
    """Delete the application and wait for DescribeApplication to stop answering."""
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
            raise AssertionError(f"application {name} still described after {_DELETE_DEADLINE_S}s")
        time.sleep(3)


def _glue_db(ctx) -> str:
    """A Glue database under a minted name, with its delete registered. Returns the name."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_scn_flk_db_")
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real flink studio"})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own identity."""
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
    """The CatalogConfiguration block a Studio notebook declares. A Studio notebook REQUIRES a
    resolvable Glue database: with the block omitted, CreateApplication resolves the database
    named `default`, so a check that omitted it would depend on whether this account happens to
    hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
