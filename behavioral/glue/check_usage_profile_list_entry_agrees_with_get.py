"""usage-profile-list-entry-agrees-with-get."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'usage-profile-list-entry-agrees-with-get'
GROUP = 'usage-profiles'
SERVICES = ['glue']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _entry(glue, name: str) -> list[dict]:
    """The ListUsageProfiles entries named ``name``, across every page."""
    hits: list[dict] = []
    kwargs: dict = {"MaxResults": 25}
    for _ in range(40):
        resp = glue.list_usage_profiles(**kwargs)
        hits.extend(p for p in resp.get("Profiles", []) if p["Name"] == name)
        if not resp.get("NextToken"):
            return hits
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError("ListUsageProfiles kept returning a NextToken after 40 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, the ListUsageProfiles entry for a profile carries the same name,
    description, creation and modification times as GetUsageProfile; a new profile has no
    modification time, and the update stamps one after the unchanged creation time.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-glueup-")
    config = {"JobConfiguration": {
        "workerType": {"DefaultValue": "G.2X", "AllowedValues": ["G.2X"]},
        "numberOfWorkers": {"DefaultValue": "3", "MinValue": "2", "MaxValue": "6"},
    }}

    glue.create_usage_profile(Name=name, Description="worker bounds for nightly jobs",
                              Configuration=config, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_usage_profile(Name=name),
                             "EntityNotFoundException"))
    first = glue.get_usage_profile(Name=name)
    assert "LastModifiedOn" not in first, (
        f"a profile never updated already reports LastModifiedOn {first['LastModifiedOn']!r}"
    )
    # Keep the update's modification time distinct from the creation time at second resolution.
    time.sleep(2)
    revised = "worker bounds for nightly and hourly jobs"
    glue.update_usage_profile(Name=name, Description=revised, Configuration=config)

    deadline = time.monotonic() + 60
    while True:
        got = glue.get_usage_profile(Name=name)
        listed = _entry(glue, name)
        settled = (got.get("Description") == revised and len(listed) == 1
                   and listed[0].get("Description") == revised)
        if settled or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert got.get("Description") == revised, (
        f"GetUsageProfile description is {got.get('Description')!r}, expected the updated one"
    )
    assert len(listed) == 1, f"ListUsageProfiles held {len(listed)} entries named the profile"
    item = listed[0]
    for member in ("Name", "Description", "CreatedOn", "LastModifiedOn"):
        assert member in item and member in got, (
            f"{member} missing: list has {sorted(item)!r}, get has {sorted(got)!r}"
        )
        assert item[member] == got[member], (
            f"{member}: list {item[member]!r} vs get {got[member]!r}"
        )
    assert got["CreatedOn"] == first["CreatedOn"], (
        f"the update moved CreatedOn from {first['CreatedOn']!r} to {got['CreatedOn']!r}"
    )
    assert got["LastModifiedOn"] > got["CreatedOn"], (
        f"modified at {got['LastModifiedOn']!r}, not after creation at {got['CreatedOn']!r}"
    )
    assert got["Configuration"] == config, f"configuration read back as {got['Configuration']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
