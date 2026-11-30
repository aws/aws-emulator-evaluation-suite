"""stop-and-force-stop-of-a-never-started-studio-notebook-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-and-force-stop-of-a-never-started-studio-notebook-rejected"
GROUP = "rejected-state-transition"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopApplication, plain or with Force, on a READY Studio notebook is ResourceInUseException,
    while an update on it mints a new version; refused stops leave status and version untouched.
    Reference: https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_StopApplication.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    db = _glue_db(ctx)
    role = _studio_role(ctx)
    app = ctx.unique_name("sim2real-flk-stop-")
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration={"ZeppelinApplicationConfiguration": {
                    "CatalogConfiguration": {"GlueDataCatalogConfiguration": {
                        "DatabaseARN": f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{db}"}}}})
    start = _describe(ctx, app)
    assert (start["ApplicationStatus"], start["ApplicationVersionId"]) == ("READY", 1), (
        f"the never-started notebook is {(start['ApplicationStatus'], start['ApplicationVersionId'])!r}, "
        f"expected ('READY', 1)"
    )

    not_running = {
        False: ("ResourceInUseException", "Application cannot be Stopped in 'READY' state"),
        True: ("ResourceInUseException", "You can't force stop an application in 'READY' status."),
    }
    for force in (False, True):
        got = _error(lambda f=force: kda.stop_application(ApplicationName=app, Force=f))
        want = not_running[force]
        assert got == want, f"StopApplication(Force={force}) on READY gave {got!r}, expected {want!r}"
    after = _describe(ctx, app)
    assert (after["ApplicationStatus"], after["ApplicationVersionId"]) == ("READY", 1), (
        f"the refused stops moved the notebook to "
        f"{(after['ApplicationStatus'], after['ApplicationVersionId'])!r}, expected ('READY', 1)"
    )

    # Positive control: the same READY notebook accepts a mutation the docs permit in READY.
    ok = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ZeppelinApplicationConfigurationUpdate": {
            "MonitoringConfigurationUpdate": {"LogLevelUpdate": "WARN"}}})["ApplicationDetail"]
    assert ok["ApplicationVersionId"] == 2, f"the control update produced version {ok['ApplicationVersionId']!r}, expected 2"
    got = _error(lambda: kda.stop_application(ApplicationName=app))
    assert got == not_running[False], (
        f"StopApplication after the update gave {got!r}, expected {not_running[False]!r}"
    )
    final = _describe(ctx, app)
    level = _zeppelin(final)["MonitoringConfigurationDescription"]["LogLevel"]
    assert (final["ApplicationStatus"], final["ApplicationVersionId"], level) == ("READY", 2, "WARN"), (
        f"after update and refused stop the notebook reads "
        f"{(final['ApplicationStatus'], final['ApplicationVersionId'], level)!r}, expected ('READY', 2, 'WARN')"
    )

    # A name that was never created is a different refusal: not found, not unavailable.
    missing = ctx.unique_name("sim2real-flk-stop-missing-")
    want = ("ResourceNotFoundException", f"Application '{missing}' does not exist")
    got = _error(lambda: kda.stop_application(ApplicationName=missing))
    assert got == want, f"StopApplication on an unknown name gave {got!r}, expected {want!r}"


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["glue:*", "logs:*"], "Resource": "*"}],
})
_RUNTIME = "ZEPPELIN-FLINK-3_0"
#: Bound on the retry of the one refusal a not-yet-assumable fresh role produces.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call succeeded where AWS refuses it: {result!r}"[:600])


def _glue_db(ctx) -> str:
    """The notebook's catalog database under a minted name, with its delete registered."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_flk_stop_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": name}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _studio_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-flk-stop-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="studio-access", PolicyDocument=_STUDIO_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="studio-access"),
                             "NoSuchEntity"))
    return arn


def _create_app(ctx, **kwargs) -> dict:
    """CreateApplication, retrying only the fresh-role refusal; the delete is registered at once."""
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


def _delete_app(ctx, name: str) -> None:
    """Delete the application and wait until DescribeApplication stops answering; raise if not."""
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
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still described {_DELETE_DEADLINE_S}s after delete")
        time.sleep(3)


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _zeppelin(detail: dict) -> dict:
    cfg = detail.get("ApplicationConfigurationDescription") or {}
    assert "ZeppelinApplicationConfigurationDescription" in cfg, (
        f"a Studio application describes no Zeppelin configuration; keys are {sorted(cfg)!r}"
    )
    return cfg["ZeppelinApplicationConfigurationDescription"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
