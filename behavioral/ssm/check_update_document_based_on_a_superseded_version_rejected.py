"""update-document-based-on-a-superseded-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-document-based-on-a-superseded-version-rejected"
GROUP = "document-versions"
SERVICES = ["ssm"]


def _doc(step_text: str) -> str:
    """Command document content whose one step prints ``step_text``; never executed."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints a fixed line.",
        "mainSteps": [{"action": "aws:runShellScript", "name": "line",
                       "inputs": {"runCommand": [f"printf '{step_text}'"]}}],
    })


def _window(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _ready(ssm, name: str, version: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name, DocumentVersion=version)["Document"]["Status"]
        if status == "Active":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"document version {version} ended up {status!r}")
        time.sleep(1)


def _numbers(ssm, name: str) -> list[str]:
    nums: list[str] = []
    kwargs = {"Name": name}
    for _ in range(10):
        page = ssm.list_document_versions(**kwargs)
        nums.extend(v["DocumentVersion"] for v in page["DocumentVersions"])
        if not page.get("NextToken"):
            return sorted(nums, key=int)
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"version listing exceeded 10 pages: {nums!r}")


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; its success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal but the call returned {result!r}")


def _cleanup_doc(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


def _step_text(ssm, name: str, version: str) -> str:
    content = json.loads(ssm.get_document(Name=name, DocumentVersion=version)["Content"])
    return content["mainSteps"][0]["inputs"]["runCommand"][0]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateDocument accepts only the latest version as its base: naming a superseded version
    is refused and mints nothing, while the latest version's number succeeds as $LATEST does.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_UpdateDocument.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-docbase-")

    ssm.create_document(Name=name, Content=_doc("alpha"), DocumentType="Command",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _cleanup_doc(ssm, n))
    _ready(ssm, name, "1", _window(ctx, 60.0))
    two = ssm.update_document(Name=name, Content=_doc("bravo"),
                              DocumentVersion="$LATEST")["DocumentDescription"]
    assert two["DocumentVersion"] == "2", f"the first update minted {two['DocumentVersion']!r}"
    _ready(ssm, name, "2", _window(ctx, 60.0))

    got = _rejection(lambda: ssm.update_document(Name=name, Content=_doc("charlie"),
                                                 DocumentVersion="1"))
    assert got == ("InvalidDocumentVersion",
                   f"Version provided for document {name} is not latest. Please provide the "
                   f"latest version to update document {name}"), (
        f"an update based on superseded version 1 was refused with {got!r}"
    )
    assert _numbers(ssm, name) == ["1", "2"], (
        f"the refused update left versions {_numbers(ssm, name)!r}"
    )
    latest = ssm.describe_document(Name=name)["Document"]["LatestVersion"]
    assert latest == "2", f"LatestVersion after the refusal is {latest!r}"

    three = ssm.update_document(Name=name, Content=_doc("charlie"),
                                DocumentVersion="2")["DocumentDescription"]
    assert three["DocumentVersion"] == "3", (
        f"the update based on latest version 2 minted {three['DocumentVersion']!r}"
    )
    _ready(ssm, name, "3", _window(ctx, 60.0))
    texts = [_step_text(ssm, name, v) for v in ("1", "2", "3")]
    assert texts == ["printf 'alpha'", "printf 'bravo'", "printf 'charlie'"], (
        f"the three versions hold {texts!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
