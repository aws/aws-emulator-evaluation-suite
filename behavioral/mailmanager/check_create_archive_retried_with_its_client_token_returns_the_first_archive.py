"""create-archive-retried-with-its-client-token-returns-the-first-archive."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-archive-retried-with-its-client-token-returns-the-first-archive"
GROUP = "idempotency"
SERVICES = ["mailmanager"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the archive's not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive_ids_by_name(mm, names: set[str]) -> dict[str, list[str]]:
    """The archive ids the account lists under each of ``names``, paged to the end."""
    found: dict[str, list[str]] = {n: [] for n in names}
    kwargs: dict = {}
    while True:
        page = mm.list_archives(**kwargs)
        for a in page["Archives"]:
            if a.get("ArchiveName") in found:
                found[a["ArchiveName"]].append(a["ArchiveId"])
        token = page.get("NextToken")
        if not token:
            return found
        kwargs = {"NextToken": token}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateArchive with the same client token and parameters returns the first
    archive's id and stores no second archive under the name.

    Reference: https://docs.aws.amazon.com/sesmailmanager/latest/APIReference/API_CreateArchive.html
    """
    mm = ctx.client("mailmanager")
    name = ctx.unique_name("sim2real-behav-mm-idem-")
    token = ctx.unique_name("sim2real-tok-")
    request = {
        "ClientToken": token,
        "ArchiveName": name,
        "Retention": {"RetentionPeriod": "THREE_MONTHS"},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    first = mm.create_archive(**request)["ArchiveId"]
    ctx.on_cleanup(_teardown(lambda a=first: mm.delete_archive(ArchiveId=a),
                             "ResourceNotFoundException"))

    second = mm.create_archive(**request)["ArchiveId"]
    if second != first:
        ctx.on_cleanup(_teardown(lambda a=second: mm.delete_archive(ArchiveId=a),
                                 "ResourceNotFoundException"))
    assert second == first, (
        f"the retried request returned a different archive id ({second!r} vs {first!r})"
    )

    got = mm.get_archive(ArchiveId=first)
    assert got["ArchiveName"] == name, f"GetArchive named {got['ArchiveName']!r}, not {name!r}"
    assert got["ArchiveState"] == "ACTIVE", f"archive state was {got['ArchiveState']!r}"
    assert got["Retention"] == {"RetentionPeriod": "THREE_MONTHS"}, (
        f"retention read back as {got['Retention']!r}"
    )

    # A control archive created after the retry: once it lists, an archive the retry stored
    # would list too, so the name's entries are read only after the control shows.
    control_name = ctx.unique_name("sim2real-behav-mm-idem-ctl-")
    control = mm.create_archive(
        ClientToken=ctx.unique_name("sim2real-tok-"),
        ArchiveName=control_name,
        Retention={"RetentionPeriod": "THREE_MONTHS"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ArchiveId"]
    ctx.on_cleanup(_teardown(lambda a=control: mm.delete_archive(ArchiveId=a),
                             "ResourceNotFoundException"))
    assert control != first, "a request with a new client token returned the first archive's id"

    # A new archive reaches the listing shortly after it is created: poll until both show.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    listed = _archive_ids_by_name(mm, {name, control_name})
    while first not in listed[name] or control not in listed[control_name]:
        if time.monotonic() > deadline:
            raise AssertionError(f"the archives never both appeared in ListArchives; saw {listed!r}")
        time.sleep(2)
        listed = _archive_ids_by_name(mm, {name, control_name})
    assert listed[name] == [first], (
        f"ListArchives holds {len(listed[name])} archive(s) named after the request, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
