"""recreated-application-name-does-not-inherit-deleted-revisions-rejected."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-application-name-does-not-inherit-deleted-revisions-rejected"
GROUP = "lifecycle"
SERVICES = ["codedeploy"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(probe, what: str, budget_s: float = 60.0):
    """Poll ``probe()`` until it returns something truthy; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        assert time.monotonic() < deadline, f"after {budget_s:.0f} s still waiting for {what}"
        time.sleep(2)


def _gone(cd, app: str) -> bool:
    try:
        cd.get_application(applicationName=app)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ApplicationDoesNotExistException":
            return True
        raise
    return False


def _digests(cd, app: str) -> list[str]:
    pages = cd.get_paginator("list_application_revisions").paginate(applicationName=app)
    return [r["appSpecContent"]["sha256"] for page in pages for r in page["revisions"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an application discards its revisions: one recreated under the same name lists none
    and refuses the old revision with RevisionDoesNotExistException until it is registered again.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_GetApplicationRevision.html
    """
    cd = ctx.client("codedeploy")
    app = ctx.unique_name("sim2real-cdreuse-")
    content = (
        "version: 0.0\n"
        "Resources:\n"
        "  - kept:\n"
        "      Type: AWS::Lambda::Function\n"
        "      Properties:\n"
        "        Name: sim2real-reuse-target\n"
        "        Alias: live\n"
        "        CurrentVersion: '5'\n"
        "        TargetVersion: '6'\n"
    )
    digest = hashlib.sha256(content.encode()).hexdigest()
    revision = {"revisionType": "AppSpecContent",
                "appSpecContent": {"content": content, "sha256": digest}}

    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )
    cd.register_application_revision(applicationName=app, revision=revision,
                                     description="before the delete")
    first = cd.get_application_revision(applicationName=app, revision=revision)
    assert first["revision"] == revision, (
        f"the registered revision read back as {first['revision']!r}, expected {revision!r}"
    )
    _until(lambda: _digests(cd, app) == [digest], "the first application to list its revision")

    cd.delete_application(applicationName=app)
    _until(lambda: _gone(cd, app), "GetApplication to report the deleted application absent")
    got = _refusal(lambda: cd.get_application_revision(applicationName=app, revision=revision))
    assert got == ("ApplicationDoesNotExistException", f"No application found for name: {app}"), (
        f"reading a revision of the deleted application gave {got!r}"
    )

    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )
    listed = _digests(cd, app)
    assert listed == [], (
        f"the recreated application lists {len(listed)} revision(s) of the deleted one: {listed!r}"
    )
    got = _refusal(lambda: cd.get_application_revision(applicationName=app, revision=revision))
    assert got == ("RevisionDoesNotExistException",
                   "No application revision found for revision."), (
        f"reading the deleted application's revision through the recreated name gave {got!r}"
    )

    cd.register_application_revision(applicationName=app, revision=revision,
                                     description="after the recreate")
    again = cd.get_application_revision(applicationName=app, revision=revision)
    assert again["revision"] == revision, (
        f"the re-registered revision read back as {again['revision']!r}, expected {revision!r}"
    )
    assert again["revisionInfo"].get("description") == "after the recreate", (
        f"the re-registered revision carries description "
        f"{again['revisionInfo'].get('description')!r}, not the one registered after the recreate"
    )
    _until(lambda: _digests(cd, app) == [digest], "the recreated application to list its revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
