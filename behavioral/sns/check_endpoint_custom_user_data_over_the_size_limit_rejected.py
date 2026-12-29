"""endpoint-custom-user-data-over-the-size-limit-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-custom-user-data-over-the-size-limit-rejected"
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


def _custom_data(sns, endpoint: str):
    """The endpoint's CustomUserData as GetEndpointAttributes reads it."""
    return sns.get_endpoint_attributes(EndpointArn=endpoint)["Attributes"].get("CustomUserData")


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
    """SetEndpointAttributes accepts a CustomUserData of exactly 2048 UTF-8 bytes and refuses 2049
    bytes as InvalidParameter, counting bytes rather than characters, and keeps the prior value.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_SetEndpointAttributes.html
    """
    sns = ctx.client("sns")
    app_arn = _application(ctx, sns, "sim2real-behav-epcud-app-")
    channel = _channel(ctx.unique_name("sim2real-epcud-"))
    endpoint = sns.create_platform_endpoint(
        PlatformApplicationArn=app_arn, Token=channel,
        Attributes={"ChannelId": channel, "UserId": ctx.unique_name("user-")})["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda e=endpoint: sns.delete_endpoint(EndpointArn=e), "NotFound"))
    at_limit = "\u00e9" * 1024  # 1024 characters, 2048 bytes in UTF-8
    sns.set_endpoint_attributes(EndpointArn=endpoint, Attributes={"CustomUserData": at_limit})
    read = _poll(ctx, lambda: _custom_data(sns, endpoint), lambda v: v == at_limit,
                 "the 2048-byte value reads back")
    assert read == at_limit, (
        f"a 2048-byte CustomUserData read back as {len(read or '')} characters, expected the "
        f"1024 characters that were set"
    )

    over = "\u20ac" * 683  # 683 characters, 2049 bytes in UTF-8
    got = _error(lambda: sns.set_endpoint_attributes(
        EndpointArn=endpoint, Attributes={"CustomUserData": over}))
    want = ("InvalidParameter",
            "Invalid parameter: Attributes Reason: Invalid value for attribute: CustomUserData: "
            "must be at most 2048 bytes long in UTF-8 encoding")
    assert got == want, f"a 2049-byte CustomUserData of 683 characters gave {got!r}"

    kept = _poll(ctx, lambda: _custom_data(sns, endpoint), lambda v: v == at_limit,
                 "the prior value still reads after the refusal")
    assert kept == at_limit, (
        f"after the refused update CustomUserData reads {len(kept or '')} characters, expected "
        f"the 1024 characters set before it"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
