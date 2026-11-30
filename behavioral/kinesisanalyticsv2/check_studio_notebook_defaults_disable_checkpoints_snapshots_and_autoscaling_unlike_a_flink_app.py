"""studio-notebook-defaults-disable-checkpoints-snapshots-and-autoscaling-unlike-a-flink-app."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-defaults-disable-checkpoints-snapshots-and-autoscaling-unlike-a-flink-app"
GROUP = "studio-notebook"
SERVICES = ["kinesisanalyticsv2"]

#: The defaults that DIFFER between the two runtimes, measured on real AWS.
_STUDIO = {"checkpointing": False, "autoscaling": False, "snapshots": False}
_FLINK = {"checkpointing": True, "autoscaling": True, "snapshots": True}


def _defaults(detail: dict) -> dict:
    cfg = detail["ApplicationConfigurationDescription"]
    flink = cfg["FlinkApplicationConfigurationDescription"]
    return {
        "checkpointing": flink["CheckpointConfigurationDescription"]["CheckpointingEnabled"],
        "autoscaling": flink["ParallelismConfigurationDescription"]["AutoScalingEnabled"],
        "snapshots": cfg["ApplicationSnapshotConfigurationDescription"]["SnapshotsEnabled"],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ZEPPELIN-FLINK notebook defaults checkpointing, autoscaling and snapshots OFF and omits the
    rollback and encryption blocks; the same omissions on a FLINK streaming app default all three
    ON with both blocks present. An emulator with one default table per application gets one wrong.
    """
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    studio = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=studio, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": _catalog(ctx, db)}},
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    flink = ctx.unique_name("sim2real-scn-flk-stream-")
    _create_app(ctx, ApplicationName=flink, RuntimeEnvironment="FLINK-1_18",
                ApplicationMode="STREAMING", ServiceExecutionRole=role,
                Tags=[{"Key": "sim2real", "Value": CHECK}])

    s, f = _describe(ctx, studio), _describe(ctx, flink)
    assert _defaults(s) == _STUDIO, f"the Studio notebook defaults to {_defaults(s)!r}, expected {_STUDIO!r}"
    assert _defaults(f) == _FLINK, f"the Flink app defaults to {_defaults(f)!r}, expected {_FLINK!r}"

    # Shared defaults: both runtimes agree on these.
    for name, detail in (("studio", s), ("flink", f)):
        flink_cfg = detail["ApplicationConfigurationDescription"]["FlinkApplicationConfigurationDescription"]
        ckpt = flink_cfg["CheckpointConfigurationDescription"]
        got = (ckpt["ConfigurationType"], ckpt["CheckpointInterval"], ckpt["MinPauseBetweenCheckpoints"])
        assert got == ("DEFAULT", 60000, 5000), f"{name} checkpoint defaults are {got!r}"
        par = flink_cfg["ParallelismConfigurationDescription"]
        got = (par["ConfigurationType"], par["Parallelism"], par["ParallelismPerKPU"],
               par["CurrentParallelism"])
        assert got == ("DEFAULT", 1, 1, 1), f"{name} parallelism defaults are {got!r}"
        mon = flink_cfg["MonitoringConfigurationDescription"]
        got = (mon["ConfigurationType"], mon["MetricsLevel"], mon["LogLevel"])
        assert got == ("DEFAULT", "APPLICATION", "INFO"), f"{name} monitoring defaults are {got!r}"

    zep = _zeppelin(s)
    level = zep["MonitoringConfigurationDescription"]["LogLevel"]
    assert level == "INFO", f"an omitted Zeppelin log level must default to INFO, got {level!r}"

    # Omissions stay omissions on the Studio record.
    cfg = s["ApplicationConfigurationDescription"]
    present = sorted(k for k in ("ApplicationSystemRollbackConfigurationDescription",
                                 "ApplicationEncryptionConfigurationDescription",
                                 "ApplicationCodeConfigurationDescription",
                                 "VpcConfigurationDescriptions") if k in cfg)
    assert present == [], f"the Studio notebook describes blocks it never had: {present!r}"
    extra = sorted(k for k in ("CustomArtifactsConfigurationDescription",
                               "DeployAsApplicationConfigurationDescription") if k in zep)
    assert extra == [], f"the Studio notebook describes Zeppelin blocks never declared: {extra!r}"
    assert "CloudWatchLoggingOptionDescriptions" not in s, (
        f"no logging option was added, yet the notebook describes "
        f"{s['CloudWatchLoggingOptionDescriptions']!r}"
    )
    # The control: the Flink app DOES describe the two blocks the Studio record omits.
    fcfg = f["ApplicationConfigurationDescription"]
    assert "ApplicationSystemRollbackConfigurationDescription" in fcfg and \
        "ApplicationEncryptionConfigurationDescription" in fcfg, (
        f"the Flink control app describes configuration keys {sorted(fcfg)!r}"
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

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and a sentinel would hide it behind something
    that reads like a naming difference.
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
