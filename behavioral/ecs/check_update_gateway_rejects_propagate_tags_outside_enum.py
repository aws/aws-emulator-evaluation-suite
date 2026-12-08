"""update-gateway-rejects-propagate-tags-outside-enum."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-gateway-rejects-propagate-tags-outside-enum"
GROUP = "gateway"
SERVICES = ["ecs", "sts"]

_LISTED = " Valid values are: "


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the error fn() raises; an unexpected success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected UpdateGateway to be refused, but it answered {answer!r}")


def _sorted_choices(message: str) -> str:
    """The message with its bracketed list of valid values in sorted order; AWS varies that order."""
    head, sep, listed = message.partition(_LISTED)
    if not sep or not (listed.startswith("[") and listed.endswith("]")):
        return message
    values = sorted(v.strip() for v in listed[1:-1].split(","))
    return f"{head}{sep}[{', '.join(values)}]"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateGateway refuses a propagateTags value outside NONE and GATEWAY, case-sensitively, before
    it looks the gateway up; both listed values pass that check and reach the gateway lookup.
    """
    ecs = ctx.client("ecs")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert partition.startswith("aws"), f"caller ARN has an unexpected partition: {partition!r}"

    gateway_name = ctx.unique_name("sim2real-behav-gwpt-")
    gateway_arn = (
        f"arn:{partition}:ecs:{ctx.region}:{ctx.account}:gateway/{gateway_name}"
        "/3c9e51d4-8a27-4f60-b1e3-6d04a2f97c18"
    )
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{ctx.unique_name('sim2real-behav-gwpt-role-')}"
    # Only the tag propagation mode varies between the calls below.
    request = {
        "gateway": gateway_arn,
        "infrastructureRoleArn": role_arn,
        "configuration": {"hostSharedAlb": {"httpDesync": "defensive"}},
    }

    for value in ("SERVICE", "gateway", "none"):
        status, code, message = _refusal(lambda v=value: ecs.update_gateway(**request, propagateTags=v))
        got = (status, code, _sorted_choices(message or ""))
        expected = (
            400,
            "InvalidParameterException",
            f"Invalid propagateTags '{value}'. Valid values are: [GATEWAY, NONE]",
        )
        assert got == expected, f"propagateTags={value!r}: expected {expected!r}, got {(status, code, message)!r}"

    # The not-found message names the requested gateway; it is graded with that ARN masked.
    for value in ("GATEWAY", "NONE"):
        status, code, message = _refusal(lambda v=value: ecs.update_gateway(**request, propagateTags=v))
        got = (status, code, (message or "").replace(gateway_arn, "<gateway-arn>"))
        expected = (400, "GatewayNotFoundException", "Gateway not found: <gateway-arn>")
        assert got == expected, f"propagateTags={value!r}: expected {expected!r}, got {got}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
