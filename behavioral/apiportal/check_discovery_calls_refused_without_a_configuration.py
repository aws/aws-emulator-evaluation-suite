"""discovery-calls-refused-without-a-configuration."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "discovery-calls-refused-without-a-configuration"
GROUP = "discovery"
SERVICES = ["apiportal"]

_NO_CONFIG = (404, "ResourceNotFoundException", "No discovery configuration exists for account.")
_SOURCES = "[CLOUDFRONT, ELB, API_GATEWAY]"


def _refusal(fn) -> tuple[int, str, str]:
    """The HTTP status, error code and message ``fn`` is refused with; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _expect(what: str, got: tuple[int, str, str], want: tuple[int, str, str]) -> None:
    """``got`` is exactly the refusal ``want``: status, code and message."""
    assert got == want, f"{what} answered {got!r}, expected {want!r}"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the account's one discovery configuration absent by default, delete, start and stop
    answer not-found, an unknown inventory item is not found but an out-of-range port fails
    validation, and an invalid source list fails validation and creates no configuration."""
    ap = ctx.client("apiportal")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    config_arn = f"arn:{partition}:apiportal:{ctx.region}:{ctx.account}:discoveryconfiguration"

    got = _refusal(lambda: ap.get_discovery_configuration())
    _expect("the default-state read", got, _NO_CONFIG)

    # Registered once no configuration is known to exist, so it can only remove one a wrongly
    # accepted call below made; deleting the configuration also stops any running discovery.
    ctx.on_cleanup(
        _teardown(lambda: ap.delete_discovery_configuration(), "ResourceNotFoundException")
    )

    _expect("delete", _refusal(lambda: ap.delete_discovery_configuration()), _NO_CONFIG)

    _expect("start", _refusal(lambda: ap.start_discovery(id=config_arn)), _NO_CONFIG)
    _expect("stop", _refusal(lambda: ap.stop_discovery(id=config_arn)), _NO_CONFIG)

    stage_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/a1b2c3d4e5/stages/prod"
    item = {
        "method": "GET",
        "host": "orders.example.com",
        "port": 443,
        "path": "/orders",
        "resourceArn": stage_arn,
    }
    got = _refusal(lambda: ap.get_api_inventory_item(**{**item, "port": 65536}))
    want = (
        400,
        "BadRequestException",
        "1 validation error detected: Value '65536' at 'port' failed to satisfy constraint: "
        "Member must have value less than or equal to 65535",
    )
    _expect("an inventory read with port 65536", got, want)
    status, code, message = _refusal(lambda: ap.get_api_inventory_item(**item))
    assert (status, code) == (404, "ResourceNotFoundException"), f"unknown item: {message!r}"
    # The message names the requested resource ARN between a fixed prefix and suffix.
    assert message.startswith("API inventory item not found for resource arn:"), message
    assert message.endswith(" with method GET and path /orders."), message

    got = _refusal(lambda: ap.put_discovery_configuration(discoverySources=["NOT_A_SOURCE"]))
    want = (
        400,
        "BadRequestException",
        "1 validation error detected: Value '[NOT_A_SOURCE]' at 'discoverySources' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must satisfy enum value "
        f"set: {_SOURCES}]",
    )
    _expect("a put with an unknown source", got, want)

    got = _refusal(lambda: ap.get_discovery_configuration())
    _expect("the read after the refused put", got, _NO_CONFIG)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
