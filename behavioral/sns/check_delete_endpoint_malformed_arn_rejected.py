"""delete-endpoint-malformed-arn-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-endpoint-malformed-arn-rejected"
GROUP = "platform-endpoints"
SERVICES = ["sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _poll(ctx, read, ok, what: str):
    """Read until ``ok(value)``; raises with the last value once the bounded wait runs out."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    value = read()
    while not ok(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not within {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _gone(ctx, read) -> tuple[str, str]:
    """(code, message) once ``read`` is refused; a delete may take a moment to be seen."""

    def attempt():
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        return None

    return _poll(ctx, attempt, lambda v: v is not None, "the deleted endpoint stops reading")


def _channel(seed: str) -> str:
    """A numeric Baidu channel id derived from a run-unique name."""
    return str(int(hashlib.sha256(seed.encode()).hexdigest(), 16))[:18]


def _application(ctx, sns, prefix: str) -> str:
    """A BAIDU platform application with placeholder credentials, deleted at the end."""
    arn = sns.create_platform_application(
        Name=ctx.unique_name(prefix), Platform="BAIDU",
        Attributes={"PlatformPrincipal": ctx.unique_name("principal-"),
                    "PlatformCredential": ctx.unique_name("credential-")},
    )["PlatformApplicationArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: sns.delete_platform_application(PlatformApplicationArn=a), "NotFound"))
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DeleteEndpoint refuses an EndpointArn that is not an endpoint ARN with InvalidParameter and
    deletes nothing, while the endpoint's own ARN deletes it.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_DeleteEndpoint.html
    """
    sns = ctx.client("sns")
    app_arn = _application(ctx, sns, "sim2real-behav-epdelarn-app-")
    channel = _channel(ctx.unique_name("sim2real-epdelarn-"))
    endpoint = sns.create_platform_endpoint(
        PlatformApplicationArn=app_arn, Token=channel,
        Attributes={"ChannelId": channel, "UserId": ctx.unique_name("user-")})["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda e=endpoint: sns.delete_endpoint(EndpointArn=e), "NotFound"))

    got = _error(lambda: sns.delete_endpoint(EndpointArn="not-an-endpoint-arn"))
    want = ("InvalidParameter",
            "Invalid parameter: EndpointArn Reason: An ARN must have at least 6 elements, not 1")
    assert got == want, f"DeleteEndpoint of a string that is not an ARN gave {got!r}"
    got2 = _error(lambda: sns.delete_endpoint(EndpointArn=app_arn))
    want2 = ("InvalidParameter",
             "Invalid parameter: EndpointArn Reason: Wrong number of slashes in relative portion "
             "of the ARN.")
    assert got2 == want2, f"DeleteEndpoint naming the platform application's ARN gave {got2!r}"

    app_attrs = sns.get_platform_application_attributes(
        PlatformApplicationArn=app_arn)["Attributes"]
    assert app_attrs.get("Enabled") == "true", (
        f"after the refused deletes the application reads Enabled {app_attrs.get('Enabled')!r}"
    )
    alive = sns.get_endpoint_attributes(EndpointArn=endpoint)["Attributes"]
    assert alive.get("Token") == channel, (
        f"after the refused deletes the endpoint reads Token {alive.get('Token')!r}, expected "
        f"the token it was created with"
    )

    sns.delete_endpoint(EndpointArn=endpoint)
    gone = _gone(ctx, lambda: sns.get_endpoint_attributes(EndpointArn=endpoint))
    assert gone == ("NotFound", "Endpoint does not exist"), (
        f"reading the endpoint after its own ARN deleted it gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
