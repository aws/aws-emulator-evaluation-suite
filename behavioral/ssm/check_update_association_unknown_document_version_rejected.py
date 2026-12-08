"""update-association-unknown-document-version-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-unknown-document-version-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]


def _script(line: str) -> str:
    """A Command document body whose one step prints ``line``."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints one fixed line.",
        "mainSteps": [
            {"action": "aws:runShellScript", "name": "say", "inputs": {"runCommand": [f"echo {line}"]}}
        ],
    })


def _code_and_message(call) -> tuple[str, str]:
    """The (Code, Message) pair ``call`` is refused with; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted when a refusal was expected: {answer!r}")


def _undo(delete, gone_code: str):
    """Run ``delete``; only the resource's own not-found code counts as already done."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return undo


def _settles(read, want, what: str, budget_s: float = 90.0) -> None:
    """Poll ``read()`` until it equals ``want``; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: reads {got!r}, expected {want!r}")
        time.sleep(2)


def _history(ssm, association_id: str) -> list[str]:
    """Every stored AssociationVersion of the association, following NextToken."""
    seen: list[str] = []
    kwargs = {"AssociationId": association_id, "MaxResults": 10}
    while True:
        page = ssm.list_association_versions(**kwargs)
        seen.extend(v["AssociationVersion"] for v in page["AssociationVersions"])
        if not page.get("NextToken"):
            return sorted(seen, key=int)
        kwargs["NextToken"] = page["NextToken"]


def _pinned(ssm, association_id: str) -> tuple[str, str]:
    """(AssociationVersion, DocumentVersion) as DescribeAssociation reports them."""
    got = ssm.describe_association(AssociationId=association_id)["AssociationDescription"]
    return got["AssociationVersion"], got.get("DocumentVersion")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAssociation pinning a document version the document does not have is refused and the
    association keeps its version and pin; pinning the document's real second version is accepted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateAssociation.html
    """
    ssm = ctx.client("ssm")
    document = ctx.unique_name("sim2real-pin-doc-")
    association_name = ctx.unique_name("sim2real-pin-")
    targets = [{"Key": "tag:sim2real-fleet", "Values": [association_name]}]

    ssm.create_document(
        Name=document,
        Content=_script("first"),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=document), "InvalidDocument"))
    revised = ssm.update_document(
        Name=document, Content=_script("second"), DocumentVersion="$LATEST", DocumentFormat="JSON"
    )["DocumentDescription"]
    assert revised["DocumentVersion"] == "2", f"UpdateDocument produced version {revised['DocumentVersion']!r}"

    created = ssm.create_association(
        Name=document,
        DocumentVersion="1",
        AssociationName=association_name,
        Targets=targets,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AssociationDescription"]
    association_id = created["AssociationId"]
    ctx.on_cleanup(_undo(
        lambda: ssm.delete_association(AssociationId=association_id), "AssociationDoesNotExist"
    ))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", association_id), (
        f"CreateAssociation returned an AssociationId of unexpected shape (length {len(association_id)})"
    )
    _settles(lambda: _pinned(ssm, association_id), ("1", "1"), "the new association's (version, pin)")

    def pin(version: str) -> dict:
        # Optional members left out of UpdateAssociation are cleared, so each call restates them.
        return ssm.update_association(
            AssociationId=association_id,
            Name=document,
            DocumentVersion=version,
            AssociationName=association_name,
            Targets=targets,
        )["AssociationDescription"]

    got = _code_and_message(lambda: pin("3"))
    assert got == ("InvalidDocumentVersion", "Document version: 3 is invalid, latest version is 2"), (
        f"pinning version 3 of a two-version document gave {got!r}"
    )
    # A read can trail a write, so each state is polled until it settles on the expected value.
    _settles(lambda: _pinned(ssm, association_id), ("1", "1"), "after the refused update, (version, pin)")
    _settles(lambda: _history(ssm, association_id), ["1"], "after the refused update, the version history")

    moved = pin("2")
    assert (moved["AssociationVersion"], moved["DocumentVersion"]) == ("2", "2"), (
        f"pinning version 2 answered {moved['AssociationVersion']!r}/{moved['DocumentVersion']!r}"
    )
    _settles(lambda: _pinned(ssm, association_id), ("2", "2"), "after pinning version 2, (version, pin)")
    _settles(lambda: _history(ssm, association_id), ["1", "2"], "after pinning version 2, the version history")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
