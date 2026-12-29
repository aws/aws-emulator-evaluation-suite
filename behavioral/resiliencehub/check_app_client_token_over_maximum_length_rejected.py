"""app-client-token-over-maximum-length-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-client-token-over-maximum-length-rejected"
GROUP = "rejection"
SERVICES = ["resiliencehub"]

TOKEN_MAX = 63
TOKEN_PATTERN = "^[A-Za-z0-9_.-]{0,63}$"


def _token(seed: str, length: int) -> str:
    """A request token of exactly ``length`` characters, drawn from this run's unique name."""
    body = seed.replace("_", "-")
    return (body + "-" + "k" * length)[:length]


def _await_app_gone(rh, arn: str, budget_s: float = 240.0) -> None:
    """Poll DescribeApp until the application reads as not found; deletion finishes in the background."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rh.describe_app(appArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"application still readable {budget_s}s after its delete")
        time.sleep(2)


def _delete_app(rh, arn: str) -> None:
    try:
        rh.delete_app(appArn=arn, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await_app_gone(rh, arn)


def _refusal(ctx, rh, **request) -> tuple[str, str]:
    """(code, message) of a CreateApp refusal; an unexpected success is deleted and raised."""
    try:
        created = rh.create_app(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    arn = created["app"]["appArn"]
    ctx.on_cleanup(lambda a=arn: _delete_app(rh, a))
    raise AssertionError(f"CreateApp accepted a request it should refuse: {created['app']!r}")


def _app_names_listed(rh, name: str) -> list[str]:
    names: list[str] = []
    kwargs = {"name": name}
    while True:
        page = rh.list_apps(**kwargs)
        names.extend(a["name"] for a in page["appSummaries"])
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApp refuses a 64-character client token, one over its 63-character maximum, and
    registers nothing under the refused name; the same request with a 63-character token succeeds.
    """
    rh = ctx.client("resiliencehub")
    refused_name = ctx.unique_name("sim2real-behav-rhtok-")
    accepted_name = ctx.unique_name("sim2real-behav-rhtok-")
    over = _token(refused_name, TOKEN_MAX + 1)
    at_max = _token(accepted_name, TOKEN_MAX)
    assert len(over) == TOKEN_MAX + 1 and len(at_max) == TOKEN_MAX, (len(over), len(at_max))

    code, message = _refusal(
        ctx, rh, name=refused_name, description="request token over its maximum", clientToken=over
    )
    # AWS reports both violated constraints, in either order; each order is one exact message.
    assert (code, message) in (
        (
            "ValidationException",
            f'[string "{over}" is too long (length: 64, maximum allowed: 63), '
            f'ECMA 262 regex "{TOKEN_PATTERN}" does not match input string "{over}"]',
        ),
        (
            "ValidationException",
            f'[ECMA 262 regex "{TOKEN_PATTERN}" does not match input string "{over}", '
            f'string "{over}" is too long (length: 64, maximum allowed: 63)]',
        ),
    ), f"a 64-character token was refused with {(code, message)!r}"

    listed = _app_names_listed(rh, refused_name)
    assert listed == [], f"the refused request left applications under its name: {listed!r}"

    created = rh.create_app(
        name=accepted_name, description="request token at its maximum", clientToken=at_max
    )["app"]
    arn = created["appArn"]
    ctx.on_cleanup(lambda a=arn: _delete_app(rh, a))
    arn_shape = (
        rf"arn:[^:]+:resiliencehub:{re.escape(ctx.region)}:{ctx.account}:app/"
        rf"[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"
    )
    assert re.fullmatch(arn_shape, arn), (
        f"CreateApp returned an ARN not of the application shape ({len(arn)} characters)"
    )
    assert created["name"] == accepted_name, f"CreateApp returned name {created['name']!r}"

    described = rh.describe_app(appArn=arn)["app"]
    assert described["name"] == accepted_name, f"DescribeApp returned name {described['name']!r}"
    assert described["status"] == "Active", f"new application status was {described['status']!r}"
    deadline = time.monotonic() + 60
    listed = _app_names_listed(rh, accepted_name)
    while listed != [accepted_name] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _app_names_listed(rh, accepted_name)
    assert listed == [accepted_name], f"ListApps by the accepted name returned {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
