"""update-app-image-config-replaces-kernel-gateway-config."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-app-image-config-replaces-kernel-gateway-config"
GROUP = "update"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:app-image-config/(.+)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_config(ctx, sm, name: str, want: dict) -> dict:
    """Poll DescribeAppImageConfig until its KernelGatewayImageConfig equals ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        desc = sm.describe_app_image_config(AppImageConfigName=name)
        got = desc.get("KernelGatewayImageConfig")
        if got == want:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"KernelGatewayImageConfig read back as {got!r}, expected {want!r}")
        time.sleep(2)


def _poll_listed(ctx, sm, name: str, want: dict) -> dict:
    """Poll ListAppImageConfigs until the one entry named ``name`` carries ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while True:
        rows = sm.list_app_image_configs(NameContains=name)["AppImageConfigs"]
        mine = [r for r in rows if r["AppImageConfigName"] == name]
        if len(mine) == 1 and mine[0].get("KernelGatewayImageConfig") == want:
            return mine[0]
        if time.monotonic() > deadline:
            shown = [r.get("KernelGatewayImageConfig") for r in mine]
            raise AssertionError(f"ListAppImageConfigs entries for this config were {shown!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateAppImageConfig replaces the kernel specs and file system settings in place: the ARN and
    CreationTime hold, LastModifiedTime moves forward, and Describe and List both show the new values.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateAppImageConfig.html
    """
    sm = ctx.client("sagemaker")
    name = ctx.unique_name("sim2real-upaic-")
    first = {
        "KernelSpecs": [{"Name": "python3", "DisplayName": "Python 3"}],
        "FileSystemConfig": {"MountPath": "/home/sagemaker-user", "DefaultUid": 1000, "DefaultGid": 100},
    }
    second = {
        "KernelSpecs": [
            {"Name": "conda-env-base-py", "DisplayName": "Base environment"},
            {"Name": "ir", "DisplayName": "R kernel"},
        ],
        "FileSystemConfig": {"MountPath": "/home/analyst", "DefaultUid": 0, "DefaultGid": 0},
    }

    created = sm.create_app_image_config(
        AppImageConfigName=name,
        KernelGatewayImageConfig=first,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: sm.delete_app_image_config(AppImageConfigName=name), "ResourceNotFound")
    )
    arn = created["AppImageConfigArn"]
    m = _ARN.match(arn)
    assert m and m.group(1) == name, f"CreateAppImageConfig returned ARN of shape {arn!r}"

    before = _poll_config(ctx, sm, name, first)

    updated = sm.update_app_image_config(AppImageConfigName=name, KernelGatewayImageConfig=second)
    assert updated["AppImageConfigArn"] == arn, (
        "UpdateAppImageConfig returned a different ARN from the one CreateAppImageConfig returned"
    )

    after = _poll_config(ctx, sm, name, second)
    assert after["AppImageConfigArn"] == arn, "DescribeAppImageConfig ARN changed across the update"
    assert after["AppImageConfigName"] == name, f"name read back as {after['AppImageConfigName']!r}"
    assert after["CreationTime"] == before["CreationTime"], (
        f"CreationTime moved from {before['CreationTime']!r} to {after['CreationTime']!r} on update"
    )
    assert after["LastModifiedTime"] > before["LastModifiedTime"], (
        f"LastModifiedTime {after['LastModifiedTime']!r} is not later than {before['LastModifiedTime']!r}"
    )

    mine = _poll_listed(ctx, sm, name, second)
    assert mine["AppImageConfigArn"] == arn, "ListAppImageConfigs shows a different ARN for this config"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
