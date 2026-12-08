"""update-app-image-config-unknown-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-app-image-config-unknown-name-rejected"
GROUP = "update"
SERVICES = ["sagemaker"]

_ARN = re.compile(r"^(arn:aws[a-z-]*:sagemaker:[a-z0-9-]+:\d{12}:app-image-config/)(.+)$")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, holds, what: str) -> None:
    """Re-evaluate ``holds()`` until it is true, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 120.0) - 30.0))
    while not holds():
        if time.monotonic() > deadline:
            raise AssertionError(what)
        time.sleep(2)


def _listed(sm, fragment: str) -> list[str]:
    """Every AppImageConfig name ListAppImageConfigs returns for NameContains=``fragment``, all pages."""
    names, kwargs = [], {"NameContains": fragment}
    while True:
        page = sm.list_app_image_configs(**kwargs)
        names += [r["AppImageConfigName"] for r in page["AppImageConfigs"]]
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _specs(sm, name: str):
    """The kernel specs DescribeAppImageConfig reports for ``name``."""
    return sm.describe_app_image_config(AppImageConfigName=name).get("KernelGatewayImageConfig", {}).get("KernelSpecs")


def _poll_specs(ctx, sm, name: str, want: list) -> None:
    """Poll DescribeAppImageConfig until its kernel specs equal ``want``."""
    _poll(ctx, lambda: _specs(sm, name) == want, f"kernel specs of {name!r} never read back as {want!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAppImageConfig on a name with no config is refused with ResourceNotFound and creates
    nothing, while the same update on a live config succeeds, as it does once that name exists.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_UpdateAppImageConfig.html
    """
    sm = ctx.client("sagemaker")
    live = ctx.unique_name("sim2real-liveaic-")
    ghost = ctx.unique_name("sim2real-ghostaic-")
    initial = {"KernelSpecs": [{"Name": "python3", "DisplayName": "Python 3"}]}
    change = {"KernelSpecs": [{"Name": "ir", "DisplayName": "R kernel"}]}

    created = sm.create_app_image_config(
        AppImageConfigName=live, KernelGatewayImageConfig=initial, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_app_image_config(AppImageConfigName=live), "ResourceNotFound"))
    m = _ARN.match(created["AppImageConfigArn"])
    assert m and m.group(2) == live, f"CreateAppImageConfig returned ARN of shape {created['AppImageConfigArn']!r}"
    arn_prefix = m.group(1)

    control = sm.update_app_image_config(AppImageConfigName=live, KernelGatewayImageConfig=change)
    assert control["AppImageConfigArn"] == created["AppImageConfigArn"], "the control update returned another ARN"
    _poll_specs(ctx, sm, live, change["KernelSpecs"])

    # Registered before the refused call so that a target wrongly creating the config still cleans up.
    ctx.on_cleanup(_teardown(lambda: sm.delete_app_image_config(AppImageConfigName=ghost), "ResourceNotFound"))
    code, message = _refusal(
        lambda: sm.update_app_image_config(AppImageConfigName=ghost, KernelGatewayImageConfig=change)
    )
    assert code == "ResourceNotFound", f"update of a config never created was refused with code {code!r}"
    assert message == f"AppImageConfig [{arn_prefix}{ghost}] does not exist", (
        f"update of a config never created was refused with message {message!r}"
    )

    code, message = _refusal(lambda: sm.describe_app_image_config(AppImageConfigName=ghost))
    assert code == "ResourceNotFound", f"describing the refused name gave code {code!r}"
    assert message == f"AppImageConfig [{arn_prefix}{ghost}] does not exist", (
        f"describing the refused name gave message {message!r}"
    )
    assert ghost not in _listed(sm, ghost), "the refused update left a config listed under its name"

    made = sm.create_app_image_config(
        AppImageConfigName=ghost, KernelGatewayImageConfig=initial, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    assert made["AppImageConfigArn"] == f"{arn_prefix}{ghost}", "creating the refused name returned an ARN of another shape"
    _poll(ctx, lambda: ghost in _listed(sm, ghost), f"{ghost!r} never listed under its own NameContains filter")
    retried = sm.update_app_image_config(AppImageConfigName=ghost, KernelGatewayImageConfig=change)
    assert retried["AppImageConfigArn"] == f"{arn_prefix}{ghost}", (
        "once the name exists, the identical update returned an ARN of another shape"
    )
    _poll_specs(ctx, sm, ghost, change["KernelSpecs"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
