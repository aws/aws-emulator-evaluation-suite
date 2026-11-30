"""deleted-app-is-not-found-on-get-and-on-a-second-delete."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "deleted-app-is-not-found-on-get-and-on-a-second-delete"
GROUP = "representation"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteApp, GetApp, a second DeleteApp and ListBranches are all refused NotFound.

    Deletion cascades to the branch table too: an emulator that drops the app record but keeps its
    branches still answers ListBranches on the dead app.
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    amp.create_branch(appId=app_id, branchName="main")
    assert amp.get_app(appId=app_id)["app"]["appId"] == app_id, "control GetApp failed"
    assert [b["branchName"] for b in amp.list_branches(appId=app_id)["branches"]] == ["main"], (
        "control ListBranches did not show main"
    )

    deleted = amp.delete_app(appId=app_id)["app"]
    assert deleted["appId"] == app_id, f"DeleteApp returned app {deleted.get('appId')!r}"

    app_gone = ("NotFoundException", f"App {app_id} not found.")
    get_app_err = _client_error(lambda: amp.get_app(appId=app_id))
    assert get_app_err == app_gone, f"GetApp after delete: {get_app_err!r}"

    second_delete_err = _client_error(lambda: amp.delete_app(appId=app_id))
    assert second_delete_err == app_gone, f"second DeleteApp: {second_delete_err!r}"

    list_branches_err = _client_error(lambda: amp.list_branches(appId=app_id))
    assert list_branches_err == app_gone, f"ListBranches after delete: {list_branches_err!r}"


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
    """The on_cleanup slot for an app: NotFound means already gone; any other failure raises."""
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
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call succeeded; real AWS refuses it: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
