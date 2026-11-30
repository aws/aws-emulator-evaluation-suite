"""create-branch-rejects-a-duplicate-branch-name."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-branch-rejects-a-duplicate-branch-name"
GROUP = "branch-validation"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateBranch for `main` is refused with the exact service message and leaves the
    original untouched: its createTime and stage must survive, and ListBranches must still hold
    exactly one branch — an emulator that upserts passes the error-code half and fails this one.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    first = amp.create_branch(
        appId=app_id, branchName="main", stage="BETA", tags={"sim2real": CHECK}
    )["branch"]

    code, message = _client_error(
        lambda: amp.create_branch(appId=app_id, branchName="main", stage="PRODUCTION")
    )
    assert code == "BadRequestException", f"a duplicate branch raised {code!r}"
    expected = f"Failed to create branch. The branch main already exists for the app {app_id}"
    assert message == expected, f"message {message!r}, expected {expected!r}"

    after = amp.get_branch(appId=app_id, branchName="main")["branch"]
    assert after["createTime"] == first["createTime"], (
        f"createTime moved from {first['createTime']!r} to {after['createTime']!r}"
    )
    assert after["stage"] == "BETA", f"the refused duplicate changed stage to {after['stage']!r}"
    names = [b["branchName"] for b in amp.list_branches(appId=app_id)["branches"]]
    assert names == ["main"], f"ListBranches returned {names!r}"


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
        ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
        return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The on_cleanup slot for an app: NotFound means already gone; anything else raises."""
    from botocore.exceptions import ClientError

    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _client_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. A SUCCESS raises: the target accepted what AWS refuses."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
