"""archived-application-refuses-update-until-unarchived-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archived-application-refuses-update-until-unarchived-rejected"
GROUP = "state"
SERVICES = ["mgn"]

_APP_ID = re.compile(r"app-[0-9a-zA-Z]{17}")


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but it succeeded: {answer!r}")


def _listed(mgn, app_id, archived):
    """Application ids ListApplications returns for ``app_id`` under the given isArchived filter."""
    items = mgn.list_applications(filters={"applicationIDs": [app_id], "isArchived": archived})["items"]
    return [a["applicationID"] for a in items]


def _app_until(mgn, app_id, want, budget_s=60.0):
    """The application as ListApplications reports it, read until ``want(app)`` holds."""
    deadline = time.monotonic() + budget_s
    while True:
        items = mgn.list_applications(filters={"applicationIDs": [app_id]})["items"]
        if len(items) == 1 and want(items[0]):
            return items[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"ListApplications never reported the expected state: {items!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """An archived application refuses UpdateApplication with ConflictException and is not found by a
    second ArchiveApplication; it lists only under isArchived true, and after UnarchiveApplication the
    identical update succeeds and persists.
    """
    mgn = ctx.client("mgn")
    app_id = mgn.create_application(
        name=ctx.unique_name("sim2real-mgn-arca-"), description="before", tags={"sim2real": CHECK}
    )["applicationID"]
    assert _APP_ID.fullmatch(app_id), f"CreateApplication returned an applicationID outside the model pattern: {app_id!r}"
    ctx.on_cleanup(
        _teardown(lambda a=app_id: mgn.delete_application(applicationID=a), "ResourceNotFoundException")
    )

    mgn.update_application(applicationID=app_id, description="first edit")
    _app_until(mgn, app_id, lambda a: a.get("description") == "first edit")

    archived = mgn.archive_application(applicationID=app_id)
    assert archived["isArchived"] is True, f"ArchiveApplication must answer isArchived true, got {archived!r}"
    _app_until(mgn, app_id, lambda a: a["isArchived"] is True)
    assert _listed(mgn, app_id, True) == [app_id], "an archived application must list under isArchived true"
    assert _listed(mgn, app_id, False) == [], "an archived application must not list under isArchived false"

    got = _refusal(lambda: mgn.update_application(applicationID=app_id, description="second edit"))
    expected = ("ConflictException", "Cannot perform actions on an archived application")
    assert got == expected, f"updating an archived application: expected {expected!r}, got {got!r}"

    code, message = _refusal(lambda: mgn.archive_application(applicationID=app_id))
    assert code == "ResourceNotFoundException", f"archiving an archived application answered {code!r}: {message!r}"
    assert (
        message.startswith("Application with Id: '") and message.endswith("' was not found") and app_id in message
    ), f"archiving an archived application must be refused naming the application, got {message!r}"

    kept = _app_until(mgn, app_id, lambda a: a["isArchived"] is True)
    assert kept.get("description") == "first edit", (
        f"the refused update must leave the description 'first edit', got {kept.get('description')!r}"
    )

    restored = mgn.unarchive_application(applicationID=app_id)
    assert restored["isArchived"] is False, f"UnarchiveApplication must answer isArchived false, got {restored!r}"
    mgn.update_application(applicationID=app_id, description="second edit")
    final = _app_until(mgn, app_id, lambda a: a.get("description") == "second edit")
    assert final["isArchived"] is False, f"the unarchived application read back archived: {final!r}"
    assert _listed(mgn, app_id, False) == [app_id], "an unarchived application must list under isArchived false"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
