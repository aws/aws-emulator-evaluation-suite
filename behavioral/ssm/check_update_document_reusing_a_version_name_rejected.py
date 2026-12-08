"""update-document-reusing-a-version-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-document-reusing-a-version-name-rejected"
GROUP = "document-versions"
SERVICES = ["ssm"]

_FIRST_LABEL = "release-1.0"
_SECOND_LABEL = "release-1.1"


def _text(note: str) -> str:
    """A Command document carrying ``note`` in its description; it is never run."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": note,
        "mainSteps": [{"action": "aws:runShellScript", "name": "show",
                       "inputs": {"runCommand": ["printf ok"]}}],
    })


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _wait_active(ssm, name: str, version: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name, DocumentVersion=version)["Document"]["Status"]
        if status == "Active":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"version {version} never became Active; last {status!r}")
        time.sleep(1)


def _version_names(ssm, name: str) -> list[tuple[str, str]]:
    """(version, VersionName) pairs ListDocumentVersions reports, in version order."""
    pairs: list[tuple[str, str]] = []
    kwargs = {"Name": name}
    for _ in range(10):
        page = ssm.list_document_versions(**kwargs)
        pairs.extend((v["DocumentVersion"], v.get("VersionName", "")) for v in page["DocumentVersions"])
        if not page.get("NextToken"):
            return sorted(pairs, key=lambda p: int(p[0]))
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListDocumentVersions did not finish in 10 pages: {pairs!r}")


def _error_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` fails with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {answer!r}")


def _discard(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDocument refuses a VersionName an earlier version already carries and mints no version,
    while the same update under a fresh VersionName succeeds and both names resolve to their versions.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateDocument.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-docvname-")

    ssm.create_document(Name=name, Content=_text("Initial revision."), DocumentType="Command",
                        DocumentFormat="JSON", VersionName=_FIRST_LABEL,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _discard(ssm, n))
    _wait_active(ssm, name, "1", _cap(ctx, 60.0))

    got = _error_of(lambda: ssm.update_document(
        Name=name, Content=_text("Second revision."), DocumentVersion="$LATEST",
        VersionName=_FIRST_LABEL))
    assert got == ("DuplicateDocumentVersionName",
                   f"Document version name {_FIRST_LABEL} has already been used for another "
                   "version of this document"), (
        f"reusing VersionName {_FIRST_LABEL!r} was refused with {got!r}"
    )
    after_refusal = _version_names(ssm, name)
    assert after_refusal == [("1", _FIRST_LABEL)], (
        f"the refused update left the versions {after_refusal!r}"
    )

    second = ssm.update_document(Name=name, Content=_text("Second revision."),
                                 DocumentVersion="$LATEST",
                                 VersionName=_SECOND_LABEL)["DocumentDescription"]
    assert (second["DocumentVersion"], second["VersionName"]) == ("2", _SECOND_LABEL), (
        f"the update under a fresh name minted {(second['DocumentVersion'], second['VersionName'])!r}"
    )
    _wait_active(ssm, name, "2", _cap(ctx, 60.0))
    assert _version_names(ssm, name) == [("1", _FIRST_LABEL), ("2", _SECOND_LABEL)], (
        f"versions after the accepted update are {_version_names(ssm, name)!r}"
    )

    by_first = ssm.get_document(Name=name, VersionName=_FIRST_LABEL)
    assert (by_first["DocumentVersion"], json.loads(by_first["Content"])["description"]) == (
        "1", "Initial revision."), f"VersionName {_FIRST_LABEL!r} resolved to {by_first!r}"
    by_second = ssm.get_document(Name=name, VersionName=_SECOND_LABEL)
    assert (by_second["DocumentVersion"], json.loads(by_second["Content"])["description"]) == (
        "2", "Second revision."), f"VersionName {_SECOND_LABEL!r} resolved to {by_second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
