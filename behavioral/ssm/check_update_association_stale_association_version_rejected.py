"""update-association-stale-association-version-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-stale-association-version-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_DOCUMENT = {
    "schemaVersion": "2.2",
    "description": "Prints one fixed line.",
    "mainSteps": [
        {"action": "aws:runShellScript", "name": "say", "inputs": {"runCommand": ["echo ready"]}}
    ],
}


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


def _state(ssm, association_id: str) -> tuple[str, str]:
    """(AssociationVersion, ComplianceSeverity) as DescribeAssociation reports them."""
    got = ssm.describe_association(AssociationId=association_id)["AssociationDescription"]
    return got["AssociationVersion"], got.get("ComplianceSeverity")


def _versions(ssm, association_id: str) -> list[str]:
    """Every stored AssociationVersion of the association, following NextToken."""
    seen: list[str] = []
    kwargs = {"AssociationId": association_id, "MaxResults": 10}
    while True:
        page = ssm.list_association_versions(**kwargs)
        seen.extend(v["AssociationVersion"] for v in page["AssociationVersions"])
        if not page.get("NextToken"):
            return sorted(seen, key=int)
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAssociation with an AssociationVersion older than the latest is refused, adds no
    version and keeps the newer settings, while the same update naming the latest version applies.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateAssociation.html
    """
    ssm = ctx.client("ssm")
    document = ctx.unique_name("sim2real-assoc-doc-")
    association_name = ctx.unique_name("sim2real-assoc-")
    targets = [{"Key": "tag:sim2real-fleet", "Values": [association_name]}]

    ssm.create_document(
        Name=document,
        Content=json.dumps(_DOCUMENT),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ssm.delete_document(Name=document), "InvalidDocument"))

    created = ssm.create_association(
        Name=document,
        AssociationName=association_name,
        Targets=targets,
        ComplianceSeverity="MEDIUM",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AssociationDescription"]
    association_id = created["AssociationId"]
    ctx.on_cleanup(_undo(
        lambda: ssm.delete_association(AssociationId=association_id), "AssociationDoesNotExist"
    ))
    assert re.fullmatch(_UUID, association_id), (
        f"CreateAssociation returned an AssociationId of unexpected shape (length {len(association_id)})"
    )
    assert created["AssociationVersion"] == "1", f"a new association is at {created['AssociationVersion']!r}"

    def update(severity: str, version: str) -> dict:
        # Optional members left out of UpdateAssociation are cleared, so each call restates them.
        return ssm.update_association(
            AssociationId=association_id,
            Name=document,
            AssociationName=association_name,
            Targets=targets,
            ComplianceSeverity=severity,
            AssociationVersion=version,
        )["AssociationDescription"]

    second = update("HIGH", "1")
    assert (second["AssociationVersion"], second["ComplianceSeverity"]) == ("2", "HIGH"), (
        f"updating version 1 gave version {second['AssociationVersion']!r} at {second['ComplianceSeverity']!r}"
    )

    _settles(lambda: _state(ssm, association_id), ("2", "HIGH"), "after the first update, (version, severity)")

    got = _code_and_message(lambda: update("LOW", "1"))
    assert got == (
        "InvalidAssociationVersion",
        f"Version 1 provided for association {association_id} is not latest. "
        f"Please provide the latest version to update association {association_id}",
    ), f"an update naming superseded version 1 gave {got!r}"

    # A read can trail a write, so each state is polled until it settles on the expected value.
    _settles(lambda: _state(ssm, association_id), ("2", "HIGH"), "after the refused update, (version, severity)")
    _settles(lambda: _versions(ssm, association_id), ["1", "2"], "after the refused update, the version history")

    third = update("LOW", "2")
    assert (third["AssociationVersion"], third["ComplianceSeverity"]) == ("3", "LOW"), (
        f"updating latest version 2 gave version {third['AssociationVersion']!r} "
        f"at {third['ComplianceSeverity']!r}"
    )
    _settles(lambda: _state(ssm, association_id), ("3", "LOW"), "after the accepted update, (version, severity)")
    _settles(lambda: _versions(ssm, association_id), ["1", "2", "3"], "after the accepted update, the version history")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
