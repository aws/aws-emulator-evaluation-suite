"""list-documents-item-agrees-with-describe-document-across-default-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-documents-item-agrees-with-describe-document-across-default-version"
GROUP = "documents"
SERVICES = ["ssm"]

_SHARED = (
    "Author", "CreatedDate", "DisplayName", "DocumentFormat", "DocumentType",
    "DocumentVersion", "Name", "Owner", "PlatformTypes", "Requires", "ReviewStatus",
    "SchemaVersion", "TargetType",
)


def _shell_doc(line: str) -> str:
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints one line.",
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "printLine",
            "inputs": {"runCommand": [f"echo {line}"]},
        }],
    })


def _ignore_gone(undo):
    """Cleanup running ``undo``; only InvalidDocument (already deleted) is swallowed."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    return _go


def _wait(read, ok, what: str, budget_s: float = 90.0):
    """``read()`` until ``ok`` holds for its value; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(1)


def _listed(ssm, name: str):
    """The ListDocuments item for ``name`` (Name prefix filter, every page), or None."""
    pages = ssm.get_paginator("list_documents").paginate(
        Filters=[{"Key": "Owner", "Values": ["Self"]}, {"Key": "Name", "Values": [name]}]
    )
    hits = [d for page in pages for d in page["DocumentIdentifiers"] if d["Name"] == name]
    assert len(hits) <= 1, f"ListDocuments returned the document {len(hits)} times"
    return hits[0] if hits else None


def _view(item: dict) -> dict:
    view = {key: item.get(key) for key in _SHARED}
    view["Tags"] = sorted((t["Key"], t["Value"]) for t in item.get("Tags") or [])
    return view


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A document's ListDocuments item and its DescribeDocument output agree on the members both
    carry and both follow a moved default version; the item's CreatedDate stays the document's
    creation while DescribeDocument dates the version.
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-listdesc-")
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "qa"}]

    ssm.create_document(
        Name=name,
        Content=_shell_doc("first"),
        DocumentType="Command",
        DocumentFormat="JSON",
        DisplayName="Print line first",
        VersionName="v-one",
        TargetType="/AWS::EC2::Instance",
        Tags=tag_list,
    )
    ctx.on_cleanup(_ignore_gone(lambda: ssm.delete_document(Name=name)))
    _wait(lambda: ssm.describe_document(Name=name)["Document"]["Status"],
          lambda s: s == "Active", "document Active")

    described = ssm.describe_document(Name=name)["Document"]
    item = _wait(lambda: _listed(ssm, name), bool, "document listed")
    assert _view(item) == _view(described), (
        f"ListDocuments item {_view(item)!r} differs from DescribeDocument {_view(described)!r}"
    )
    assert (item["DocumentVersion"], item.get("DisplayName")) == ("1", "Print line first"), (
        f"version 1 listed as {item['DocumentVersion']!r} {item.get('DisplayName')!r}"
    )
    assert described.get("VersionName") == "v-one", (
        f"DescribeDocument VersionName {described.get('VersionName')!r}, expected 'v-one'"
    )
    assert item.get("Owner") == ctx.account, "listed Owner is not the creating account"

    ssm.update_document(
        Name=name,
        Content=_shell_doc("second"),
        DocumentVersion="$LATEST",
        DisplayName="Print line second",
        VersionName="v-two",
        TargetType="/AWS::EC2::Instance",
    )
    _wait(lambda: ssm.describe_document(Name=name, DocumentVersion="2")["Document"]["Status"],
          lambda s: s == "Active", "version 2 Active")
    ssm.update_document_default_version(Name=name, DocumentVersion="2")

    described = _wait(lambda: ssm.describe_document(Name=name)["Document"],
                      lambda d: d.get("DefaultVersion") == "2", "default version 2")
    assert (described["DocumentVersion"], described.get("VersionName")) == ("2", "v-two"), (
        f"DescribeDocument after the default moved reads version "
        f"{described['DocumentVersion']!r} {described.get('VersionName')!r}"
    )
    item = _wait(lambda: _listed(ssm, name),
                 lambda i: bool(i) and i.get("DocumentVersion") == "2", "listed version 2")
    first = ssm.describe_document(Name=name, DocumentVersion="1")["Document"]
    second = ssm.describe_document(Name=name, DocumentVersion="2")["Document"]
    stamps = {
        "listed": item["CreatedDate"],
        "described": described["CreatedDate"],
        "version 1": first["CreatedDate"],
        "version 2": second["CreatedDate"],
    }
    # The listed item keeps the document's creation time; DescribeDocument dates the version.
    assert (stamps["listed"], stamps["described"]) == (stamps["version 1"], stamps["version 2"]), (
        f"CreatedDate values {stamps!r}"
    )
    listed_view, described_view = _view(item), _view(described)
    del listed_view["CreatedDate"], described_view["CreatedDate"]
    assert listed_view == described_view, (
        f"after the default moved, ListDocuments item {listed_view!r} differs from "
        f"DescribeDocument {described_view!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
