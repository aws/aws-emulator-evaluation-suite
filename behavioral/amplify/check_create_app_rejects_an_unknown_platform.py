"""create-app-rejects-an-unknown-platform."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-app-rejects-an-unknown-platform"
GROUP = "representation"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApp with a platform outside {WEB, WEB_DYNAMIC, WEB_COMPUTE} is refused with the exact
    enum-constraint message and creates no app; WEB_COMPUTE itself is accepted.
    """
    amp = ctx.client("amplify")
    name = ctx.unique_name("sim2real-amp-badplat-")

    err = _client_error(lambda: amp.create_app(name=name, platform="STATIC_SITE"))
    assert err == (
        "ValidationException",
        "1 validation error detected: Value 'STATIC_SITE' at 'platform' failed to satisfy "
        "constraint: Member must satisfy enum value set: [WEB_COMPUTE, WEB_DYNAMIC, WEB]",
    ), err
    same_name = [a["appId"] for p in amp.get_paginator("list_apps").paginate() for a in p["apps"]
                 if a["name"] == name]
    assert same_name == [], f"the refused CreateApp still left apps named {name!r}: {same_name!r}"

    ok = _create_app(ctx, platform="WEB_COMPUTE")
    assert ok["platform"] == "WEB_COMPUTE", f"the control app's platform is {ok['platform']!r}"


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a full recording pass can exhaust it and a check must wait for the bucket to refill
#: rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
_CREATE_APP_DEADLINE_S = 1500.0


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Amplify throttles CreateApp account-wide with BadRequestException "Rate exceeded"; that refusal
    is retried with a bounded backoff, and every other refusal is raised as the finding it is.
    """
    from botocore.exceptions import ClientError

    amp = ctx.client("amplify")
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    kwargs.setdefault("tags", {"sim2real": CHECK})
    deadline = time.monotonic() + _CREATE_APP_DEADLINE_S
    delay = 10.0
    while True:
        try:
            app = amp.create_app(**kwargs)["app"]
        except ClientError as exc:
            throttled = (
                exc.response["Error"]["Code"] == "BadRequestException"
                and "Rate exceeded" in str(exc)
            )
            if not throttled or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 60.0)
            continue
        app_id = app["appId"]
        ctx.on_cleanup(lambda: _ignore(lambda: amp.delete_app(appId=app_id)))
        return app


def _ignore(fn):
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _client_error(fn) -> tuple[str, str]:
    """Call fn() and return its (code, message); an unexpected success raises, so an emulator
    accepting a call real AWS refuses never reads as a mere code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as e:
        err = e.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a ClientError, call succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
