"""list-read-set-jobs-of-deleted-sequence-store-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-read-set-jobs-of-deleted-sequence-store-rejected"
GROUP = "state"
SERVICES = ["omics"]

_STORE_GONE_WAIT_S = 120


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


def _error(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _store_gone(omics, store_id: str) -> bool:
    try:
        omics.get_sequence_store(id=store_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _listings(omics, store_id: str) -> dict:
    """Each job listing of the store, by the member that carries its jobs."""
    return {
        "importJobs": lambda: omics.list_read_set_import_jobs(sequenceStoreId=store_id),
        "exportJobs": lambda: omics.list_read_set_export_jobs(sequenceStoreId=store_id),
        "activationJobs": lambda: omics.list_read_set_activation_jobs(sequenceStoreId=store_id),
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The import, export and activation job listings of a sequence store answer while it exists
    and are refused as not found once it is deleted.

    Reference: https://docs.aws.amazon.com/omics/latest/api/API_ListReadSetImportJobs.html
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(name=ctx.unique_name("sim2real-omics-gone-"),
                                           tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9]{10,36}", store_id), (
        f"CreateSequenceStore answered an id of {len(store_id)} chars that is not 10-36 digits")

    for member, call in _listings(omics, store_id).items():
        answer = call()
        # An empty listing may leave its list member out or return it empty; anything else fails.
        assert answer.get(member, "absent") in ("absent", []), (
            f"a store that ran no job answered {member} as {answer.get(member)!r}")
        assert "nextToken" not in answer, f"a store that ran no job pages its {member}"

    omics.delete_sequence_store(id=store_id)
    deadline = time.monotonic() + _STORE_GONE_WAIT_S
    while not _store_gone(omics, store_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"store {store_id} still reads back after its delete")
        time.sleep(2)

    expected = ("ResourceNotFoundException", "The specified sequence store does not exist.")
    for member, call in _listings(omics, store_id).items():
        answered = _error(call)
        assert answered == expected, (
            f"listing {member} of the deleted store answered {answered!r}, not {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
