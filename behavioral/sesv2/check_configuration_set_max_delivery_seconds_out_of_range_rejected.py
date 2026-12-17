"""configuration-set-max-delivery-seconds-out-of-range-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-set-max-delivery-seconds-out-of-range-rejected"
GROUP = "configuration-sets"
SERVICES = ["sesv2"]

_LOW, _HIGH = 300, 50400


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
    """(code, message) of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _create(ctx, ses, prefix: str, seconds: int) -> str:
    name = ctx.unique_name(prefix)
    ses.create_configuration_set(
        ConfigurationSetName=name,
        DeliveryOptions={"MaxDeliverySeconds": seconds},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n), "NotFoundException"
    ))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationSet accepts MaxDeliverySeconds at 300 and 50400 and refuses 299 and
    50401 with BadRequestException, leaving no configuration set behind under the refused name.
    """
    # The SDK enforces the modelled range itself; switched off so the service answers.
    ses = ctx.client("sesv2", config=Config(parameter_validation=False))

    for seconds in (_LOW, _HIGH):
        name = _create(ctx, ses, "sim2real-cfgset-edge-", seconds)
        stored = ses.get_configuration_set(ConfigurationSetName=name)["DeliveryOptions"]
        assert stored.get("MaxDeliverySeconds") == seconds, (
            f"MaxDeliverySeconds={seconds} was stored as {stored!r}"
        )

    for seconds, bound in ((_LOW - 1, f"greater than or equal to {_LOW}"),
                           (_HIGH + 1, f"less than or equal to {_HIGH}")):
        name = ctx.unique_name("sim2real-cfgset-past-")
        # Registered before the create, so a set a target wrongly accepts is still removed.
        ctx.on_cleanup(_teardown(
            lambda n=name: ses.delete_configuration_set(ConfigurationSetName=n),
            "NotFoundException",
        ))
        refused = _refusal(lambda n=name, s=seconds: ses.create_configuration_set(
            ConfigurationSetName=n,
            DeliveryOptions={"MaxDeliverySeconds": s},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        ))
        expected = (
            "1 validation error detected: Value at 'deliveryOptions.maxDeliverySeconds' "
            f"failed to satisfy constraint: Member must have value {bound}"
        )
        assert refused == ("BadRequestException", expected), (
            f"MaxDeliverySeconds={seconds} was answered {refused!r}"
        )
        absent = _refusal(lambda n=name: ses.get_configuration_set(ConfigurationSetName=n))
        assert absent == ("NotFoundException", f"Configuration set <{name}> does not exist."), (
            f"after the refused create, GetConfigurationSet answered {absent!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
