"""studio-notebook-duplicate-name-rejected-and-leaves-the-original-untouched."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-duplicate-name-rejected-and-leaves-the-original-untouched"
GROUP = "rejected-configuration"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateApplication under a taken name is refused, and the first notebook is unchanged.

    The refusal carries the exact code and message; the original's ARN, version, runtime, mode,
    description and timestamp stay put, and the same body succeeds under a fresh name.
    """
    role = _studio_role(ctx)
    cfg = {"ZeppelinApplicationConfiguration": {"CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}}
    app = ctx.unique_name("sim2real-scn-flk-")
    first = _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                        ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                        ApplicationDescription="original", ApplicationConfiguration=cfg,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    before = _describe(ctx, app)

    err = _error(lambda: ctx.client("kinesisanalyticsv2").create_application(
        ApplicationName=app, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
        ServiceExecutionRole=role, ApplicationDescription="replacement",
        ApplicationConfiguration=cfg))
    assert err["Code"] == "ResourceInUseException", (
        f"a second create under the taken name {app!r} answered {err['Code']!r}, expected "
        f"'ResourceInUseException'"
    )
    expected_msg = f"Application '{app}' already exists."
    assert err["Message"] == expected_msg, (
        f"the duplicate-create refusal said {err['Message']!r}, expected {expected_msg!r}"
    )

    after = _describe(ctx, app)
    keys = ("ApplicationARN", "ApplicationVersionId", "RuntimeEnvironment", "ApplicationMode",
            "CreateTimestamp", "ApplicationDescription")
    changed = {k: (before.get(k), after.get(k)) for k in keys if before.get(k) != after.get(k)}
    assert changed == {}, f"the refused create changed the original notebook: {changed!r}"
    assert after["ApplicationDescription"] == "original", (
        f"the original's description is now {after.get('ApplicationDescription')!r}"
    )
    assert after["ApplicationARN"] == first["ApplicationARN"], (
        f"the ARN moved from {first['ApplicationARN']!r} to {after['ApplicationARN']!r}"
    )

    # Positive control: the same body under a fresh name is accepted.
    other = ctx.unique_name("sim2real-scn-flk-")
    made = _create_app(ctx, ApplicationName=other, RuntimeEnvironment=_RUNTIME,
                       ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                       ApplicationDescription="replacement", ApplicationConfiguration=cfg,
                       Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert made["ApplicationName"] == other and made["ApplicationVersionId"] == 1, (
        f"the control create under a fresh name answered {made!r}"[:600]
    )


#: The trust policy letting kinesisanalytics.amazonaws.com assume the notebook's execution role.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy (`studio-access`) granting the catalog, storage and logging access a Studio
#: notebook needs.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Zeppelin-on-Flink Studio runtime this check exercises.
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
    that one refusal is the sanctioned replacement; every other error raises immediately. The
    delete is registered as soon as the create returns, before any assertion can abort the check.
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
                f"application {name} still described after {_DELETE_DEADLINE_S}s of DeleteApplication"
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
    """The CatalogConfiguration block a Studio notebook requires: with the block omitted,
    CreateApplication resolves the database named `default`, so a check that omitted it would
    depend on whether this account happens to hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
