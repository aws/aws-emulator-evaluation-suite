"""studio-notebook-with-a-role-that-does-not-exist-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-with-a-role-that-does-not-exist-rejected"
GROUP = "rejected-reference"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A notebook naming an execution role that does not exist is refused at create and at update.

    The service assumes the role while validating the request, so a dangling ARN is refused up
    front, and the refused update leaves the real role and version untouched.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    cfg = {"ZeppelinApplicationConfiguration": {"CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}}
    missing = role.rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-scn-flk-missing-")

    # Control first: the real role is assumable (this also absorbs its propagation window).
    ok = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=ok, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
                ServiceExecutionRole=role, ApplicationConfiguration=cfg,
                Tags=[{"Key": "sim2real", "Value": CHECK}])

    bad = ctx.unique_name("sim2real-scn-flk-")
    ctx.on_cleanup(lambda: _delete_app(ctx, bad))  # in case the target wrongly accepts it
    error = _error(lambda: kda.create_application(
        ApplicationName=bad, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
        ServiceExecutionRole=missing, ApplicationConfiguration=cfg,
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    assert error["Code"] == "InvalidArgumentException", (
        f"CreateApplication with the nonexistent role {missing!r} answered {error['Code']!r}, "
        f"expected 'InvalidArgumentException'"
    )
    expected_message = (
        f"Kinesis Analytics service doesn't have sufficient privileges to assume the role: "
        f"{missing}. Please check the role provided."
    )
    assert error["Message"] == expected_message, (
        f"CreateApplication with the nonexistent role {missing!r} answered message "
        f"{error['Message']!r}, expected {expected_message!r}"
    )
    error = _error(lambda: ctx.client("kinesisanalyticsv2").describe_application(
        ApplicationName=bad))
    assert error["Code"] == "ResourceNotFoundException", (
        f"the refused notebook {bad!r} exists: DescribeApplication answered {error['Code']!r}"
    )
    expected_message = f"Application '{bad}' does not exist."
    assert error["Message"] == expected_message, (
        f"the refused notebook {bad!r} describe failure message is {error['Message']!r}, "
        f"expected {expected_message!r}"
    )

    error = _error(lambda: kda.update_application(
        ApplicationName=ok, CurrentApplicationVersionId=1, ServiceExecutionRoleUpdate=missing))
    assert error["Code"] == "InvalidArgumentException", (
        f"UpdateApplication to the nonexistent role answered {error['Code']!r}, expected "
        f"'InvalidArgumentException'"
    )
    expected_message = (
        f"Kinesis Analytics service doesn't have sufficient privileges to assume the role: "
        f"{missing}. Please check the role provided."
    )
    assert error["Message"] == expected_message, (
        f"UpdateApplication to the nonexistent role answered message {error['Message']!r}, "
        f"expected {expected_message!r}"
    )
    detail = _describe(ctx, ok)
    assert (detail["ServiceExecutionRole"], detail["ApplicationVersionId"]) == (role, 1), (
        f"the refused role update left (role, version) "
        f"{(detail['ServiceExecutionRole'], detail['ApplicationVersionId'])!r}"
    )


#: The trust policy a Studio notebook's execution role needs, verbatim in shape.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy (`studio-access`) granting the broad access a Studio notebook role needs, verbatim in shape.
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
    """The notebook's execution role, with its trust and access policy and its cleanup registered."""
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
    that one refusal is the sanctioned replacement for a fixed sleep. The delete is registered as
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
                f"application {name} still described {_DELETE_DEADLINE_S}s after delete"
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
    """The database ARN in the shape CreateApplication's CatalogConfiguration expects, from the target's own identity."""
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
    """The CatalogConfiguration block a Studio notebook needs. A Studio notebook REQUIRES a resolvable Glue
    database: with the block omitted, CreateApplication resolves the database named `default`, so a
    check that omitted it would depend on whether this account happens to hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
