"""delivery-options-unknown-tls-policy-and-max-delivery-above-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delivery-options-unknown-tls-policy-and-max-delivery-above-limit-rejected"
GROUP = "configuration-set-v2"
SERVICES = ["sesv2"]

_CEILING = 50400


def _refused(call) -> tuple[str, str]:
    """(Code, Message) of the ClientError call() raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the put was expected to be refused, yet it returned {answer!r}")


def _drop(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutConfigurationSetDeliveryOptions refuses a TlsPolicy outside REQUIRE/OPTIONAL and a
    MaxDeliverySeconds one past 50400 with BadRequestException, storing nothing, while REQUIRE
    and exactly 50400 are accepted.
    """
    sesv2 = ctx.client("sesv2")
    cset = ctx.unique_name("sim2real-dlvopt-")
    sesv2.create_configuration_set(
        ConfigurationSetName=cset, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _drop(lambda n=cset: sesv2.delete_configuration_set(ConfigurationSetName=n), "NotFoundException")
    )

    def options() -> dict:
        return sesv2.get_configuration_set(ConfigurationSetName=cset)["DeliveryOptions"]

    sesv2.put_configuration_set_delivery_options(ConfigurationSetName=cset, MaxDeliverySeconds=600)
    before = options()
    assert before.get("MaxDeliverySeconds") == 600 and "TlsPolicy" not in before, (
        f"the starting put of MaxDeliverySeconds=600 reads back as {before!r}"
    )

    got = _refused(
        lambda: sesv2.put_configuration_set_delivery_options(
            ConfigurationSetName=cset, TlsPolicy="STRICT"
        )
    )
    want = (
        "BadRequestException",
        "1 validation error detected: Value at 'tlsPolicy' failed to satisfy constraint: "
        "Member must satisfy enum value set: [OPTIONAL, REQUIRE]",
    )
    assert got == want, f"an out-of-enum TlsPolicy was refused with {got!r}, expected {want!r}"
    assert options() == before, "a refused TlsPolicy put changed the stored delivery options"

    got = _refused(
        lambda: sesv2.put_configuration_set_delivery_options(
            ConfigurationSetName=cset, MaxDeliverySeconds=_CEILING + 1
        )
    )
    want = (
        "BadRequestException",
        "1 validation error detected: Value at 'maxDeliverySeconds' failed to satisfy constraint: "
        f"Member must have value less than or equal to {_CEILING}",
    )
    assert got == want, (
        f"MaxDeliverySeconds={_CEILING + 1} was refused with {got!r}, expected {want!r}"
    )
    assert options() == before, "a refused MaxDeliverySeconds put changed the stored delivery options"

    sesv2.put_configuration_set_delivery_options(
        ConfigurationSetName=cset, TlsPolicy="REQUIRE", MaxDeliverySeconds=_CEILING
    )
    after = options()
    observed = (after.get("TlsPolicy"), after.get("MaxDeliverySeconds"))
    assert observed == ("REQUIRE", _CEILING), (
        f"the legal neighbours TlsPolicy=REQUIRE and MaxDeliverySeconds={_CEILING} read back as {observed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
