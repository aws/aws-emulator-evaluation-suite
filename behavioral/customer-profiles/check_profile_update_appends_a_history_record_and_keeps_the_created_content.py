"""profile-update-appends-a-history-record-and-keeps-the-created-content."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-update-appends-a-history-record-and-keeps-the-created-content"
GROUP = "data-plane"
SERVICES = ["customer-profiles"]

_RECORD_ID = "^[a-f0-9]{32}$"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _history(cp, domain, profile_id, **filters):
    records, token = [], None
    while True:
        page = cp.list_profile_history_records(
            DomainName=domain, ProfileId=profile_id, **filters, **({"NextToken": token} if token else {})
        )
        records.extend(page.get("ProfileHistoryRecords", []))
        token = page.get("NextToken")
        if not token:
            return records


def _await_history(ctx, cp, domain, profile_id, want_actions):
    """Poll until the profile's history holds a record of every action in ``want_actions``."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        records = _history(cp, domain, profile_id)
        if want_actions <= {r["ActionType"] for r in records}:
            return records
        if time.monotonic() > deadline:
            raise AssertionError(f"history never held {sorted(want_actions)}: {records!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateProfile appends an UPDATED history record carrying the new value, while the CREATED
    record read through GetProfileHistoryRecord still holds the content the profile was created with.
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-behav-cphu-")

    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=3,
        Tags={"sim2real": "profile-update-history"},
    )
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    profile_id = cp.create_profile(DomainName=domain, FirstName="Jane", LastName="Doe")["ProfileId"]
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile(DomainName=domain, ProfileId=profile_id), "ResourceNotFoundException"
    ))
    _await_history(ctx, cp, domain, profile_id, {"CREATED"})

    cp.update_profile(DomainName=domain, ProfileId=profile_id, LastName="Major")
    records = _await_history(ctx, cp, domain, profile_id, {"CREATED", "UPDATED"})

    by_action = {}
    for rec in records:
        assert re.fullmatch(_RECORD_ID, rec["Id"]), f"history record Id has an unexpected shape: {rec!r}"
        assert rec["ObjectTypeName"] == "_profile", f"profile history names another type: {rec!r}"
        by_action.setdefault(rec["ActionType"], []).append(rec)
    assert len(by_action["CREATED"]) == 1, f"expected one CREATED record, got {by_action['CREATED']!r}"
    assert len(by_action["UPDATED"]) == 1, f"expected one UPDATED record, got {by_action['UPDATED']!r}"

    created = cp.get_profile_history_record(
        DomainName=domain, ProfileId=profile_id, Id=by_action["CREATED"][0]["Id"]
    )
    created_content = json.loads(created["Content"])
    assert created["ActionType"] == "CREATED", f"CREATED record read back as {created['ActionType']!r}"
    assert (created_content.get("FirstName"), created_content.get("LastName")) == ("Jane", "Doe"), (
        f"the CREATED record's content changed after the update: {created_content!r}"
    )

    updated = cp.get_profile_history_record(
        DomainName=domain, ProfileId=profile_id, Id=by_action["UPDATED"][0]["Id"]
    )
    updated_content = json.loads(updated["Content"])
    assert updated["ActionType"] == "UPDATED", f"UPDATED record read back as {updated['ActionType']!r}"
    assert updated_content.get("LastName") == "Major", (
        f"the UPDATED record does not carry the new LastName: {updated_content!r}"
    )

    only_updates = _history(cp, domain, profile_id, ActionType="UPDATED")
    assert [r["Id"] for r in only_updates] == [by_action["UPDATED"][0]["Id"]], (
        f"filtering on ActionType UPDATED returned {only_updates!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
