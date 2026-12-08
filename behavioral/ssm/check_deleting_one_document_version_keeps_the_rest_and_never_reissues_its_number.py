"""deleting-one-document-version-keeps-the-rest-and-never-reissues-its-number."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-one-document-version-keeps-the-rest-and-never-reissues-its-number"
GROUP = "document-versions"
SERVICES = ["ssm"]


def _command_doc(marker: str) -> str:
    """A Command document whose single step echoes ``marker``; it is never run."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": f"Echoes {marker}.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "say",
                       "inputs": {"runCommand": [f"echo {marker}"]}}],
    })


def _left_s(ctx, want: float) -> float:
    """``want`` seconds, or less when the runner's remaining time is shorter."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _await_active(ssm, name: str, version: str, budget_s: float) -> None:
    """Poll DescribeDocument until ``version`` of ``name`` reports Active."""
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name, DocumentVersion=version)["Document"]["Status"]
        if status == "Active":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"version {version} of the document stayed {status!r}")
        time.sleep(1)


def _versions(ssm, name: str) -> list[str]:
    """Every version number ListDocumentVersions reports for ``name``, following tokens."""
    out: list[str] = []
    kwargs = {"Name": name}
    for _ in range(10):
        page = ssm.list_document_versions(**kwargs)
        out.extend(v["DocumentVersion"] for v in page["DocumentVersions"])
        if not page.get("NextToken"):
            return sorted(out, key=int)
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ListDocumentVersions kept paging after 10 pages: {out!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _drop(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteDocument with one DocumentVersion removes exactly that version, leaves the others and
    the default readable, and the next update mints a new number rather than reusing the freed one.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DeleteDocument.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-docver-")

    created = ssm.create_document(Name=name, Content=_command_doc("first"), DocumentType="Command",
                                  DocumentFormat="JSON",
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _drop(ssm, n))
    assert created["DocumentDescription"]["DocumentVersion"] == "1", (
        f"a new document began at version {created['DocumentDescription']['DocumentVersion']!r}"
    )
    _await_active(ssm, name, "1", _left_s(ctx, 60.0))

    for marker, want in (("second", "2"), ("third", "3")):
        got = ssm.update_document(Name=name, Content=_command_doc(marker),
                                  DocumentVersion="$LATEST")["DocumentDescription"]
        assert got["DocumentVersion"] == want, (
            f"an update minted version {got['DocumentVersion']!r}, expected {want!r}"
        )
        _await_active(ssm, name, want, _left_s(ctx, 60.0))

    ssm.delete_document(Name=name, DocumentVersion="2")

    listed = _versions(ssm, name)
    assert listed == ["1", "3"], f"after deleting version 2 the versions listed are {listed!r}"

    gone = _refusal(lambda: ssm.get_document(Name=name, DocumentVersion="2"))
    assert gone == ("InvalidDocument",
                    f"Document with name {name} with version 2 does not exist."), (
        f"reading the deleted version 2 gave {gone!r}"
    )

    third = json.loads(ssm.get_document(Name=name, DocumentVersion="3")["Content"])
    assert third["description"] == "Echoes third.", f"version 3 now holds {third!r}"
    default = ssm.get_document(Name=name)
    assert (default["DocumentVersion"], json.loads(default["Content"])["description"]) == (
        "1", "Echoes first."), (
        f"the default read returned version {default['DocumentVersion']!r}"
    )
    described = ssm.describe_document(Name=name)["Document"]
    assert (described["DefaultVersion"], described["LatestVersion"]) == ("1", "3"), (
        f"DescribeDocument reports default {described['DefaultVersion']!r} and latest "
        f"{described['LatestVersion']!r}, expected '1' and '3'"
    )

    fourth = ssm.update_document(Name=name, Content=_command_doc("fourth"),
                                 DocumentVersion="$LATEST")["DocumentDescription"]
    assert fourth["DocumentVersion"] == "4", (
        f"the update after deleting version 2 minted {fourth['DocumentVersion']!r}, expected '4'"
    )
    _await_active(ssm, name, "4", _left_s(ctx, 60.0))
    assert _versions(ssm, name) == ["1", "3", "4"], (
        f"versions after the next update are {_versions(ssm, name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
