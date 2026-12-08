"""delete-document-default-version-rejected-until-the-default-moves."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-document-default-version-rejected-until-the-default-moves"
GROUP = "document-versions"
SERVICES = ["ssm"]


def _body(tag: str) -> str:
    """Command document content that differs by ``tag``; nothing ever runs it."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": f"Revision {tag}.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "noop",
                       "inputs": {"runCommand": [f"true # {tag}"]}}],
    })


def _remaining(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _until_active(ssm, name: str, version: str, budget_s: float) -> None:
    """Wait for ``version`` of document ``name`` to report Active."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name, DocumentVersion=version)["Document"]["Status"]
        if status == "Active":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"document version {version} is {status!r}, never Active")
        time.sleep(1)


def _listed(ssm, name: str) -> list[tuple[str, bool]]:
    """(version, is-default) for every version ListDocumentVersions returns."""
    rows: list[tuple[str, bool]] = []
    kwargs = {"Name": name}
    for _ in range(10):
        page = ssm.list_document_versions(**kwargs)
        rows.extend((v["DocumentVersion"], v["IsDefaultVersion"]) for v in page["DocumentVersions"])
        if not page.get("NextToken"):
            return sorted(rows, key=lambda r: int(r[0]))
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListDocumentVersions still paging after 10 pages: {rows!r}")


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when it succeeds instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _remove(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDocument refuses to delete the document's default version and keeps every version,
    and the same request succeeds once UpdateDocumentDefaultVersion has moved the default away.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DeleteDocument.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-docdefault-")

    ssm.create_document(Name=name, Content=_body("one"), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _remove(ssm, n))
    _until_active(ssm, name, "1", _remaining(ctx, 60.0))
    second = ssm.update_document(Name=name, Content=_body("two"),
                                 DocumentVersion="$LATEST")["DocumentDescription"]
    assert second["DocumentVersion"] == "2", f"the update minted {second['DocumentVersion']!r}"
    _until_active(ssm, name, "2", _remaining(ctx, 60.0))

    before = _listed(ssm, name)
    assert before == [("1", True), ("2", False)], f"versions before the delete were {before!r}"

    got = _refused(lambda: ssm.delete_document(Name=name, DocumentVersion="1"))
    assert got == ("InvalidDocumentOperation",
                   "Default version of the document can't be deleted."), (
        f"deleting the default version 1 was refused with {got!r}"
    )
    after = _listed(ssm, name)
    assert after == before, f"the refused delete changed the versions to {after!r}"
    still = json.loads(ssm.get_document(Name=name, DocumentVersion="1")["Content"])
    assert still["description"] == "Revision one.", f"version 1 now reads {still!r}"

    moved = ssm.update_document_default_version(Name=name, DocumentVersion="2")
    assert moved["Description"]["DefaultVersion"] == "2", (
        f"the default moved to {moved['Description']['DefaultVersion']!r}"
    )

    ssm.delete_document(Name=name, DocumentVersion="1")
    remaining = _listed(ssm, name)
    assert remaining == [("2", True)], f"after deleting version 1 the versions are {remaining!r}"
    missing = ("InvalidDocument", f"Document with name {name} with version 1 does not exist.")
    gone = _refused(lambda: ssm.get_document(Name=name, DocumentVersion="1"))
    assert gone == missing, f"reading the deleted version 1 was refused with {gone!r}"
    revert = _refused(lambda: ssm.update_document_default_version(Name=name, DocumentVersion="1"))
    assert revert == missing, (
        f"making the deleted version 1 the default was refused with {revert!r}"
    )
    served = ssm.get_document(Name=name)
    assert served["DocumentVersion"] == "2", (
        f"the default read now serves version {served['DocumentVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
