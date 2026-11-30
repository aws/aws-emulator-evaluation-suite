"""list-apps-pages-one-app-at-a-time-through-next-token."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-apps-pages-one-app-at-a-time-through-next-token"
GROUP = "representation"
SERVICES = ["amplify"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApps with maxResults=1 returns one app per page and a nextToken that reaches every app.

    The account may already hold other apps; the walk must find this check's two exactly once
    each, one app per page, and terminate.
    """
    amp = ctx.client("amplify")
    mine = {_create_app(ctx)["appId"] for _ in range(2)}
    assert len(mine) == 2, f"two CreateApp calls produced ids {sorted(mine)!r}"

    seen: list[str] = []
    pages, token = 0, None
    while True:
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = amp.list_apps(**kwargs)
        pages += 1
        assert len(resp["apps"]) <= 1, f"page {pages} held {len(resp['apps'])} apps with maxResults=1"
        seen.extend(a["appId"] for a in resp["apps"])
        token = resp.get("nextToken")
        if not token:
            break
        if pages > 500:
            raise AssertionError("ListApps never stopped returning a nextToken")
    ours = [a for a in seen if a in mine]
    assert sorted(ours) == sorted(mine), f"the walk found {sorted(ours)!r} of {sorted(mine)!r}"
    assert len(seen) == len(set(seen)), f"the walk repeated apps: {seen!r}"
    assert pages >= 2, f"two apps fit in {pages} pages at maxResults=1"


#: Every wait below is bounded by one of these. The CreateApp one is long on purpose: Amplify's
#: default quota is 25 app creations per hour per account (Service Quotas, "Maximum app creations
#: per hour"), so a run that creates several apps in a row can exhaust it and must wait for the
#: bucket to refill rather than fail on our own throttling. Declaring it lifts the suite budget to 1800 s.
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
        ctx.on_cleanup(lambda: _delete_app(amp, app_id))
        return app


def _delete_app(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; any other failure raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
