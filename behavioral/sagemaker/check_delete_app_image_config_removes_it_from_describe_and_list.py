"""delete-app-image-config-removes-it-from-describe-and-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-app-image-config-removes-it-from-describe-and-list"
GROUP = "studio"
SERVICES = ["sagemaker"]

_CONFIG_ARN = re.compile(r"^arn:aws[a-z\-]*:sagemaker:[a-z0-9\-]+:(\d{12}):app-image-config/(.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, within the check's remaining time; raise otherwise."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(10.0, min(120.0, left - 30.0))
    delay = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read was {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _listed_names(sm, name: str) -> list:
    out = []
    for page in sm.get_paginator("list_app_image_configs").paginate(NameContains=name):
        out.extend(c.get("AppImageConfigName") for c in page.get("AppImageConfigs", []))
    return out


def _create(sm, name: str, value: str) -> str:
    resp = sm.create_app_image_config(
        AppImageConfigName=name,
        JupyterLabAppImageConfig={
            "ContainerConfig": {"ContainerEnvironmentVariables": {"RUN_LABEL": value}}
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    return resp["AppImageConfigArn"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAppImageConfig removes the config from DescribeAppImageConfig and the listing, a
    second delete is refused as not found, and the freed name can be created again.
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-aic-del-")

    arn = _create(sm, name, "first")
    ctx.on_cleanup(_teardown(lambda: sm.delete_app_image_config(AppImageConfigName=name),
                             "ResourceNotFound"))
    m = _CONFIG_ARN.match(arn)
    assert m and m.group(1) == ctx.account and m.group(2) == name, (
        f"CreateAppImageConfig returned an ARN not of the form arn:<partition>:sagemaker:"
        f"<region>:<this account>:app-image-config/<name>: {arn!r}"
    )

    described = sm.describe_app_image_config(AppImageConfigName=name)
    assert described["AppImageConfigArn"] == arn, "DescribeAppImageConfig returned another ARN"
    assert described["AppImageConfigName"] == name, (
        f"described name {described.get('AppImageConfigName')!r}, expected {name!r}"
    )
    env = described["JupyterLabAppImageConfig"]["ContainerConfig"]["ContainerEnvironmentVariables"]
    assert env == {"RUN_LABEL": "first"}, f"described environment variables {env!r}"

    _wait_for(
        ctx,
        lambda: _listed_names(sm, name),
        lambda names: name in names,
        "ListAppImageConfigs never listed the created config",
    )

    deleted = sm.delete_app_image_config(AppImageConfigName=name)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"DeleteAppImageConfig answered HTTP {deleted['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    code, message = _refusal(lambda: sm.describe_app_image_config(AppImageConfigName=name))
    assert (code, message) == ("ResourceNotFound", f"AppImageConfig [{arn}] does not exist"), (
        f"describing the deleted config gave code {code!r} and message {message!r}"
    )
    _wait_for(
        ctx,
        lambda: _listed_names(sm, name),
        lambda names: name not in names,
        "the deleted config stayed in ListAppImageConfigs",
    )

    code, message = _refusal(lambda: sm.delete_app_image_config(AppImageConfigName=name))
    assert (code, message) == ("ResourceNotFound", f"AppImageConfig [{arn}] does not exist"), (
        f"deleting the config a second time gave code {code!r} and message {message!r}"
    )

    reused = _create(sm, name, "second")
    assert reused == arn, "the recreated config's ARN differs from the one the name first had"
    fresh = sm.describe_app_image_config(AppImageConfigName=name)
    env = fresh["JupyterLabAppImageConfig"]["ContainerConfig"]["ContainerEnvironmentVariables"]
    assert env == {"RUN_LABEL": "second"}, (
        f"the recreated config carries environment variables {env!r}, expected the new ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
