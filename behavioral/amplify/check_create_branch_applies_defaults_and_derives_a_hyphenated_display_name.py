"""create-branch-applies-defaults-and-derives-a-hyphenated-display-name."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-branch-applies-defaults-and-derives-a-hyphenated-display-name"
GROUP = "representation"
SERVICES = ["amplify"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBranch defaults round-trip, and a branch name with a slash gets a hyphenated displayName.

    The displayName is DERIVED into the branch URL's hostname label, so a slash in the branch name
    must surface there as a hyphen, not an echo of the raw name.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    main = amp.get_branch(appId=app_id, branchName="main")["branch"]
    defaults = {k: main.get(k) for k in ("stage", "displayName", "enableAutoBuild", "ttl",
                                         "enableBasicAuth", "enablePerformanceMode",
                                         "enablePullRequestPreview", "totalNumberOfJobs")}
    assert defaults == {"stage": "NONE", "displayName": "main", "enableAutoBuild": True, "ttl": "5",
                        "enableBasicAuth": False, "enablePerformanceMode": False,
                        "enablePullRequestPreview": False, "totalNumberOfJobs": "0"}, (
        f"main branch defaults {defaults!r}"
    )
    assert main["branchArn"].endswith(f"apps/{app_id}/branches/main"), f"branchArn {main['branchArn']!r}"

    amp.create_branch(appId=app_id, branchName="feature/a", stage="PRODUCTION", framework="React",
                      description="probe branch", enableAutoBuild=False)
    feat = amp.get_branch(appId=app_id, branchName="feature/a")["branch"]
    declared = {k: feat.get(k) for k in ("branchName", "stage", "framework", "description",
                                         "enableAutoBuild", "displayName")}
    assert declared == {"branchName": "feature/a", "stage": "PRODUCTION", "framework": "React",
                        "description": "probe branch", "enableAutoBuild": False,
                        "displayName": "feature-a"}, f"feature/a branch {declared!r}"

    names = sorted(b["branchName"] for b in amp.list_branches(appId=app_id)["branches"])
    assert names == ["feature/a", "main"], f"ListBranches returned {names!r}"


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
        ctx.on_cleanup(lambda: _delete_app(amp, app_id))
        return app


def _delete_app(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
