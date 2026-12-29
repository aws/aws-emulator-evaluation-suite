"""update-device-pool-rules-replace-existing-rules."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-device-pool-rules-replace-existing-rules"
GROUP = "device-pool"
SERVICES = ["devicefarm"]

_ANDROID_PHONES = [
    {"attribute": "PLATFORM", "operator": "EQUALS", "value": '"ANDROID"'},
    {"attribute": "FORM_FACTOR", "operator": "EQUALS", "value": '"PHONE"'},
]
_IOS_ONLY = [{"attribute": "PLATFORM", "operator": "EQUALS", "value": '"IOS"'}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rule_set(rules) -> set:
    return {(r["attribute"], r["operator"], r["value"]) for r in rules}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Rules sent to UpdateDevicePool replace the pool's rules as a whole, and an update that
    sends no rules leaves them as they are.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_UpdateDevicePool.html
    """
    df = ctx.client("devicefarm")
    project_arn = df.create_project(name=ctx.unique_name("sim2real-dfpool-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=project_arn: df.delete_project(arn=a), "NotFoundException"))

    pool_name = ctx.unique_name("sim2real-dfpool-")
    pool_arn = df.create_device_pool(
        projectArn=project_arn, name=pool_name, rules=_ANDROID_PHONES
    )["devicePool"]["arn"]
    ctx.on_cleanup(_teardown(lambda a=pool_arn: df.delete_device_pool(arn=a), "NotFoundException"))

    before = df.get_device_pool(arn=pool_arn)["devicePool"]
    assert _rule_set(before["rules"]) == _rule_set(_ANDROID_PHONES), (
        f"the created pool read back rules {before['rules']!r}, expected {_ANDROID_PHONES!r}"
    )

    updated = df.update_device_pool(arn=pool_arn, rules=_IOS_ONLY)["devicePool"]
    assert _rule_set(updated["rules"]) == _rule_set(_IOS_ONLY), (
        f"UpdateDevicePool returned rules {updated['rules']!r}, expected only {_IOS_ONLY!r}"
    )

    after = df.get_device_pool(arn=pool_arn)["devicePool"]
    assert _rule_set(after["rules"]) == _rule_set(_IOS_ONLY), (
        f"after the update the pool read back rules {after['rules']!r}: the sent rules must "
        f"replace the earlier PLATFORM and FORM_FACTOR rules, expected only {_IOS_ONLY!r}"
    )

    renamed = ctx.unique_name("sim2real-dfpool-renamed-")
    df.update_device_pool(arn=pool_arn, name=renamed)
    kept = df.get_device_pool(arn=pool_arn)["devicePool"]
    assert kept["name"] == renamed, f"the rename read back name {kept['name']!r}, expected {renamed!r}"
    assert _rule_set(kept["rules"]) == _rule_set(_IOS_ONLY), (
        f"an update without rules changed them to {kept['rules']!r}, expected {_IOS_ONLY!r} kept"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
