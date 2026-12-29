"""update-device-pool-max-devices-with-clear-max-devices-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-pool-max-devices-with-clear-max-devices-rejected"
GROUP = "device-pool"
SERVICES = ["devicefarm"]

_RULES = [{"attribute": "PLATFORM", "operator": "EQUALS", "value": '"ANDROID"'}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDevicePool refuses clearMaxDevices together with maxDevices and keeps the pool's
    limit, while clearMaxDevices on its own removes the limit.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_UpdateDevicePool.html
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-dfmax-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))

    pool_arn = df.create_device_pool(
        projectArn=project_arn, name=ctx.unique_name("sim2real-dfmax-"), rules=_RULES, maxDevices=2,
    )["devicePool"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=pool_arn: df.delete_device_pool(arn=a), "NotFoundException"))

    got = _refusal(lambda: df.update_device_pool(arn=pool_arn, clearMaxDevices=True, maxDevices=3))
    assert got == (
        "ArgumentException", "You can only specify one of clearMaxDevices or maxDevices"
    ), (
        f"clearMaxDevices with maxDevices in one request was refused with {got!r}"
    )

    kept = df.get_device_pool(arn=pool_arn)["devicePool"]
    assert kept.get("maxDevices") == 2, (
        f"the refused update left maxDevices {kept.get('maxDevices')!r}, expected 2 kept"
    )

    df.update_device_pool(arn=pool_arn, clearMaxDevices=True)
    cleared = df.get_device_pool(arn=pool_arn)["devicePool"]
    assert "maxDevices" not in cleared, (
        f"clearMaxDevices alone left maxDevices {cleared.get('maxDevices')!r} on the pool"
    )
    assert cleared["rules"] == _RULES, (
        f"clearing the limit changed the rules to {cleared['rules']!r}, expected {_RULES!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
