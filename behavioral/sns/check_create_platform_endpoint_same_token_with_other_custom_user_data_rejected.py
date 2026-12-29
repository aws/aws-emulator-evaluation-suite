"""create-platform-endpoint-same-token-with-other-custom-user-data-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-platform-endpoint-same-token-with-other-custom-user-data-rejected"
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


def _listed(sns, app_arn: str) -> list[str]:
    """Every endpoint ARN the application lists, across pages."""
    arns: list[str] = []
    for page in sns.get_paginator("list_endpoints_by_platform_application").paginate(
            PlatformApplicationArn=app_arn):
        arns.extend(e["EndpointArn"] for e in page.get("Endpoints", []))
    return arns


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
    """CreatePlatformEndpoint is idempotent for a token with identical attributes, and refuses the
    same token with other CustomUserData as InvalidParameter, leaving the endpoint unchanged.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_CreatePlatformEndpoint.html
    """
    sns = ctx.client("sns")
    app_arn = _application(ctx, sns, "sim2real-behav-eptok-app-")
    channel = _channel(ctx.unique_name("sim2real-eptok-"))
    attrs = {"ChannelId": channel, "UserId": ctx.unique_name("user-")}

    first = sns.create_platform_endpoint(
        PlatformApplicationArn=app_arn, Token=channel, CustomUserData="original",
        Attributes=attrs)["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda e=first: sns.delete_endpoint(EndpointArn=e), "NotFound"))

    again = sns.create_platform_endpoint(
        PlatformApplicationArn=app_arn, Token=channel, CustomUserData="original",
        Attributes=attrs)["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda e=again: sns.delete_endpoint(EndpointArn=e), "NotFound"))
    assert again == first, (
        f"repeating the create with identical input returned a different endpoint ARN; "
        f"same={again == first!r}"
    )

    got = _error(lambda: sns.create_platform_endpoint(
        PlatformApplicationArn=app_arn, Token=channel, CustomUserData="replacement",
        Attributes=attrs))
    want = ("InvalidParameter",
            f"Invalid parameter: Token Reason: Endpoint {first} already exists with the same "
            f"Token, but different attributes.")
    assert got == want, f"re-creating the token with other CustomUserData gave {got!r}"

    now = _poll(ctx, lambda: sns.get_endpoint_attributes(EndpointArn=first)["Attributes"],
                lambda a: a.get("CustomUserData") == "original", "the original value reads")
    assert now.get("CustomUserData") == "original", (
        f"after the refused create the endpoint reads CustomUserData "
        f"{now.get('CustomUserData')!r}, expected 'original'"
    )
    listed = _poll(ctx, lambda: _listed(sns, app_arn), lambda arns: first in arns,
                   "the endpoint appears in ListEndpointsByPlatformApplication")
    assert listed == [first], (
        f"the application lists {len(listed)} endpoint(s), expected exactly the one created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
