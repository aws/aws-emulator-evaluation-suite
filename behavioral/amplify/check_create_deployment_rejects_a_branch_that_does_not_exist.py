"""create-deployment-rejects-a-branch-that-does-not-exist."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-deployment-rejects-a-branch-that-does-not-exist"
GROUP = "job-validation"
SERVICES = ["amplify"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDeployment on a branch the app does not have is refused NotFound and consumes no job
    number: the control's first real deployment on the same app still gets job "1".
    """
    amp = ctx.client("amplify")
    app_id = _create_app(ctx)["appId"]
    branch_name = "main"
    err = _client_error(lambda: amp.create_deployment(appId=app_id, branchName=branch_name))
    expected = ("NotFoundException", f"Branch {branch_name} not found.")
    assert err == expected, f"deploying to a missing branch raised {err}, expected {expected}"

    amp.create_branch(appId=app_id, branchName=branch_name)
    dep = amp.create_deployment(appId=app_id, branchName=branch_name)
    assert dep["jobId"] == "1", f"the first real deployment got jobId {dep['jobId']!r}"
    assert dep["zipUploadUrl"].startswith("https://"), (
        f"CreateDeployment returned upload URL {dep['zipUploadUrl']!r}, expected an https URL"
    )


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
    """Call fn() and return its (code, message); an unexpected success raises, so an emulator
    accepting a call real AWS refuses never reads as a mere code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a ClientError, call succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
