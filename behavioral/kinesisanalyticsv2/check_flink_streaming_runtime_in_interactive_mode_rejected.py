"""flink-streaming-runtime-in-interactive-mode-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "flink-streaming-runtime-in-interactive-mode-rejected"
GROUP = "rejected-configuration"
SERVICES = ["kinesisanalyticsv2"]

#: A plain (non-Studio) Flink runtime. ApplicationMode is optional for it and, left out, the
#: service defaults it to STREAMING; INTERACTIVE belongs only to a ZEPPELIN-FLINK Studio notebook.
_RUNTIME = "FLINK-1_18"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Flink app created with ApplicationMode omitted defaults to STREAMING and settles READY;
    the identical runtime explicitly given INTERACTIVE mode is refused with that pairing's exact
    error, since INTERACTIVE belongs only to a ZEPPELIN-FLINK Studio notebook.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/how-notebook.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    role = _role(ctx)

    ok = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=ok, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role,
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    detail = _describe(ctx, ok)
    assert detail["ApplicationMode"] == "STREAMING", (
        f"{ok!r} created with ApplicationMode omitted describes mode "
        f"{detail.get('ApplicationMode')!r}, expected the default 'STREAMING'"
    )
    assert detail["ApplicationStatus"] == "READY", (
        f"a never-started Flink app describes status {detail['ApplicationStatus']!r}, expected 'READY'"
    )

    bad = ctx.unique_name("sim2real-scn-flk-stream-")
    ctx.on_cleanup(lambda: _delete_app(ctx, bad))  # in case the target wrongly accepts it
    err = _error(lambda: kda.create_application(
        ApplicationName=bad, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
        ServiceExecutionRole=role, Tags=[{"Key": "sim2real", "Value": CHECK}]))
    expected = (
        f"Invalid configuration provided. ApplicationMode 'INTERACTIVE' is not applicable to "
        f"runtime environment : {_RUNTIME}"
    )
    assert (err["Code"], err["Message"]) == ("InvalidArgumentException", expected), (
        f"{_RUNTIME} in INTERACTIVE mode answered {(err['Code'], err['Message'])!r}, expected "
        f"{('InvalidArgumentException', expected)!r}"
    )

    missing = _error(lambda: kda.describe_application(ApplicationName=bad))
    expected_missing = f"Application '{bad}' does not exist."
    assert (missing["Code"], missing["Message"]) == ("ResourceNotFoundException", expected_missing), (
        f"the refused interactive Flink app {bad!r} answers "
        f"{(missing['Code'], missing['Message'])!r}, expected "
        f"{('ResourceNotFoundException', expected_missing)!r}"
    )


def _error(fn) -> dict:
    """The AWS error (Code and Message) raised by fn().

    Raises if the call SUCCEEDS: an emulator accepting input real AWS rejects is the strongest
    signal this check can produce.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the call succeeded where real AWS rejects it: {result!r}"[:600])


def _role(ctx) -> str:
    """The app's execution role, trusting kinesisanalytics.amazonaws.com, with its cleanup registered."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-flk-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return arn


def _create_app(ctx, **kwargs) -> dict:
    """CreateApplication, retrying ONLY the fresh-role refusal, and registering the delete.

    A role created seconds earlier is not yet assumable by the service, which answers
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A bounded retry of
    that one refusal stands in for a fixed sleep; every other error is raised immediately. The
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
            raise AssertionError(f"application {name} still described after {_DELETE_DEADLINE_S}s")
        time.sleep(3)


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
