"""zeppelin-runtime-in-streaming-or-unset-mode-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "zeppelin-runtime-in-streaming-or-unset-mode-rejected"
GROUP = "rejected-configuration"
SERVICES = ["kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ZEPPELIN-FLINK Studio runtime is refused in STREAMING mode and with ApplicationMode
    omitted (which otherwise defaults to STREAMING), and creates nothing either time; the identical
    configuration with INTERACTIVE is accepted and creates the notebook.
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _studio_role(ctx)
    cfg = {"ZeppelinApplicationConfiguration": {"CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}}

    # Positive control FIRST: it also absorbs the fresh role's propagation window, so the refusals
    # below cannot be the assume-role refusal (which shares their error code).
    ok = ctx.unique_name("sim2real-scn-flk-")
    made = _create_app(ctx, ApplicationName=ok, RuntimeEnvironment=_RUNTIME,
                       ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                       ApplicationConfiguration=cfg)
    assert made["ApplicationMode"] == "INTERACTIVE", f"the control describes {made.get('ApplicationMode')!r}"

    streaming = ctx.unique_name("sim2real-scn-flk-")
    ctx.on_cleanup(lambda: _delete_app(ctx, streaming))  # in case the target wrongly accepts it
    got = _error(lambda: kda.create_application(
        ApplicationName=streaming, RuntimeEnvironment=_RUNTIME, ApplicationMode="STREAMING",
        ServiceExecutionRole=role, ApplicationConfiguration=cfg))
    want = ("InvalidArgumentException", "Invalid configuration provided. ApplicationMode "
            f"'STREAMING' is not applicable to runtime environment : {_RUNTIME}")
    assert got == want, f"a Studio runtime in STREAMING mode answered {got!r}, expected {want!r}"
    got = _error(lambda: ctx.client("kinesisanalyticsv2").describe_application(
        ApplicationName=streaming))
    want = ("ResourceNotFoundException", f"Application '{streaming}' does not exist.")
    assert got == want, (
        f"the refused STREAMING notebook {streaming!r}: DescribeApplication answered {got!r}, "
        f"expected {want!r}"
    )

    unset = ctx.unique_name("sim2real-scn-flk-")
    ctx.on_cleanup(lambda: _delete_app(ctx, unset))
    got = _error(lambda: kda.create_application(
        ApplicationName=unset, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role,
        ApplicationConfiguration=cfg))
    want = ("InvalidArgumentException", "Invalid configuration provided. ApplicationMode "
            f"'null' is not applicable to runtime environment : {_RUNTIME}")
    assert got == want, (
        f"a Studio runtime with no ApplicationMode answered {got!r}, expected {want!r}"
    )
    got = _error(lambda: ctx.client("kinesisanalyticsv2").describe_application(
        ApplicationName=unset))
    want = ("ResourceNotFoundException", f"Application '{unset}' does not exist.")
    assert got == want, (
        f"the refused mode-less notebook {unset!r}: DescribeApplication answered {got!r}, "
        f"expected {want!r}"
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


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A bounded retry of
    that one refusal is the correct handling; everything else raises immediately. The delete is
    registered as soon as the create returns, before any assertion can abort the check.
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
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real flink studio"},
                         Tags={"sim2real": CHECK})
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
