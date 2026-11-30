"""studio-notebook-created-through-the-cli-describes-as-the-sdk-one-does."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "studio-notebook-created-through-the-cli-describes-as-the-sdk-one-does"
GROUP = "studio-notebook"
SERVICES = ["kinesisanalyticsv2"]

_CONFIG = {
    "FlinkApplicationConfiguration": {"ParallelismConfiguration": {
        "ConfigurationType": "CUSTOM", "Parallelism": 1, "ParallelismPerKPU": 1,
        "AutoScalingEnabled": False}},
    "ZeppelinApplicationConfiguration": {"MonitoringConfiguration": {"LogLevel": "INFO"}},
}


def _projection(detail: dict) -> dict:
    cfg = detail["ApplicationConfigurationDescription"]
    par = cfg["FlinkApplicationConfigurationDescription"]["ParallelismConfigurationDescription"]
    zep = cfg["ZeppelinApplicationConfigurationDescription"]
    return {
        "runtime": detail["RuntimeEnvironment"],
        "mode": detail.get("ApplicationMode"),
        "status": detail["ApplicationStatus"],
        "version": detail["ApplicationVersionId"],
        "parallelism": {k: par.get(k) for k in ("ConfigurationType", "Parallelism",
                                                 "ParallelismPerKPU", "AutoScalingEnabled")},
        "log_level": zep["MonitoringConfigurationDescription"]["LogLevel"],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A `create-application` call built by the CLI and one built by the SDK describe one notebook.

    The CLI serialises the whole configuration as one JSON string where the SDK builds a dict, so
    the requests are separate shapes; this asserts they converge on the identical description.
    """
    require_tools("aws")
    role = _studio_role(ctx)
    config = json.loads(json.dumps(_CONFIG))
    config["ZeppelinApplicationConfiguration"]["CatalogConfiguration"] = _catalog(ctx, _glue_db(ctx))

    sdk_app = ctx.unique_name("sim2real-scn-flk-sdk-")
    _create_app(ctx, ApplicationName=sdk_app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration=config,
                Tags=[{"Key": "sim2real", "Value": CHECK}])

    cli_app = ctx.unique_name("sim2real-scn-flk-cli-")
    argv = ["aws", "kinesisanalyticsv2", "create-application",
            "--application-name", cli_app,
            "--runtime-environment", _RUNTIME,
            "--application-mode", "INTERACTIVE",
            "--service-execution-role", role,
            "--application-configuration", json.dumps(config),
            "--tags", f"Key=sim2real,Value={CHECK}",
            "--region", ctx.region, "--output", "json"]
    ctx.on_cleanup(lambda: _delete_app(ctx, cli_app))
    proc = subprocess.run(argv, env=ctx.subprocess_env(), capture_output=True, text=True,
                          timeout=60)
    assert proc.returncode == 0, f"aws create-application failed: {proc.stderr[-600:]}"
    out = json.loads(proc.stdout)["ApplicationDetail"]
    assert out["ApplicationName"] == cli_app, f"the CLI answered for {out['ApplicationName']!r}"

    sdk = _projection(_describe(ctx, sdk_app))
    cli = _projection(_describe(ctx, cli_app))
    assert sdk == cli, f"the SDK-built notebook describes {sdk!r}, the CLI-built one {cli!r}"
    want = {"runtime": _RUNTIME, "mode": "INTERACTIVE", "status": "READY", "version": 1,
            "parallelism": _CONFIG["FlinkApplicationConfiguration"]["ParallelismConfiguration"],
            "log_level": "INFO"}
    assert cli == want, f"the CLI-built notebook describes {cli!r}, declared {want!r}"


#: The trust policy the notebook's execution role gets, verbatim in shape.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy attached (`studio-access`), verbatim in shape.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio runtime under test.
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
                f"application {name} still described after {_DELETE_DEADLINE_S}s")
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
    """The CatalogConfiguration block a Studio notebook needs. A Studio notebook REQUIRES a
    resolvable Glue database: with the block omitted, CreateApplication resolves the database named
    `default`, so a check that omitted it would depend on whether this account happens to hold
    one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
