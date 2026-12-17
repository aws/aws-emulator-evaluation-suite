"""app-create-name-in-use-refused-unchanged."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'app-create-name-in-use-refused-unchanged'
GROUP = 'apps'
SERVICES = ['amplifygen3', 'iam', 'logs']

_GONE_WAIT_S = 240.0
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "amplifygen3.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(20.0, min(wanted, left - 60.0))


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _delete_app(amp, app: str, budget_s: float) -> None:
    """DeleteApp, then poll GetApp until the app reads not found."""
    _teardown(lambda: amp.delete_app(AppName=app), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            amp.get_app(AppName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"app still readable {budget_s:.0f}s after DeleteApp")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _reap_app_logs(logs, app: str, budget_s: float) -> None:
    """Delete the app's log groups until three reads in a row find none."""
    prefix = f"/aws/amplifygen3/{app}/"
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = [g["logGroupName"] for g in logs.describe_log_groups(
            logGroupNamePrefix=prefix)["logGroups"]]
        clean = 0 if found else clean + 1
        for group in found:
            _teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                      "ResourceNotFoundException")()
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups under {prefix} keep coming back: {found!r}")
            time.sleep(2)


def _environments(amp, app: str) -> dict[str, str]:
    """Environment type -> execution role ARN for every environment of ``app``."""
    roles: dict[str, str] = {}
    kwargs: dict = {"AppName": app}
    while True:
        page = amp.list_environments(**kwargs)
        for env in page["Environments"]:
            got = amp.get_environment(AppName=app, EnvironmentName=env["EnvironmentName"])
            roles[got["Type"]] = got["EnvironmentRoleArn"]
        if not page.get("NextToken"):
            return roles
        kwargs["NextToken"] = page["NextToken"]


def _request(app: str, role_arn: str, edition: str) -> dict:
    return {
        "AppName": app,
        "DefaultEnvironmentsConfiguration": [
            {"EnvironmentType": kind, "EnvironmentPermissionsConfig": {"ExecutionRoleArn": role_arn}}
            for kind in ("PRODUCTION", "PREVIEW")
        ],
        "Tags": {"edition": edition},
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApp with the name of an existing app is refused with ConflictException and changes
    nothing: the app keeps its ARN, creation time, tags and the execution role of each default
    environment, while the same request under a free name creates an app with its own settings.
    """
    amp = ctx.client("amplifygen3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    roles = []
    for label in ("a", "b"):
        role_name = ctx.unique_name(f"sim2real-behav-ag3-{label}-")
        arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
        roles.append(arn)
    # fixed-wait: IAM propagation of the new execution roles exposes no condition to poll.
    time.sleep(12)

    first = ctx.unique_name("sim2real-behav-ag3-")
    ctx.on_cleanup(lambda: _reap_app_logs(logs, first, _cap(ctx, _GONE_WAIT_S)))
    first_arn = amp.create_app(**_request(first, roles[0], "first"))["AppArn"]
    ctx.on_cleanup(lambda: _delete_app(amp, first, _cap(ctx, _GONE_WAIT_S)))
    expected_arn = f"arn:aws:amplifygen3:{ctx.region}:{ctx.account}:app/{first}"
    assert first_arn == expected_arn, f"CreateApp returned AppArn {first_arn!r}"

    before = amp.get_app(AppName=first)
    assert _environments(amp, first) == {"PRODUCTION": roles[0], "PREVIEW": roles[0]}, (
        f"the new app's environments are {_environments(amp, first)!r}")

    code, message = _error(lambda: amp.create_app(**_request(first, roles[1], "second")))
    assert (code, message) == ("ConflictException", f"App with name '{first}' already exists"), (
        f"CreateApp with a name in use gave {(code, message)!r}")

    after = amp.get_app(AppName=first)
    assert (after["AppArn"], after["CreatedAt"]) == (before["AppArn"], before["CreatedAt"]), (
        f"the refused create changed the app: {before!r} -> {after!r}")
    tags_now = amp.list_tags_for_resource(resourceArn=first_arn)["Tags"]
    assert tags_now == {"edition": "first"}, f"the refused create left tags {tags_now!r}"
    envs_now = _environments(amp, first)
    assert envs_now == {"PRODUCTION": roles[0], "PREVIEW": roles[0]}, (
        f"the refused create changed the environment roles to {envs_now!r}")

    second = ctx.unique_name("sim2real-behav-ag3-")
    ctx.on_cleanup(lambda: _reap_app_logs(logs, second, _cap(ctx, _GONE_WAIT_S)))
    second_arn = amp.create_app(**_request(second, roles[1], "second"))["AppArn"]
    ctx.on_cleanup(lambda: _delete_app(amp, second, _cap(ctx, _GONE_WAIT_S)))
    assert second_arn == f"arn:aws:amplifygen3:{ctx.region}:{ctx.account}:app/{second}", (
        f"CreateApp under a free name returned AppArn {second_arn!r}")
    control_tags = amp.list_tags_for_resource(resourceArn=second_arn)["Tags"]
    assert control_tags == {"edition": "second"}, f"the control app has tags {control_tags!r}"
    control_envs = _environments(amp, second)
    assert control_envs == {"PRODUCTION": roles[1], "PREVIEW": roles[1]}, (
        f"the control app's environment roles are {control_envs!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
