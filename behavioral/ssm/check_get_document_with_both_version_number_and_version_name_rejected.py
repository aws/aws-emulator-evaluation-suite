"""get-document-with-both-version-number-and-version-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-with-both-version-number-and-version-name-rejected"
GROUP = "document-versions"
SERVICES = ["ssm"]

_NAME_ONE = "build-a"
_NAME_TWO = "build-b"


def _payload(word: str) -> str:
    """A Command document whose description is ``word``; it is never sent to a node."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": word,
        "mainSteps": [{"action": "aws:runShellScript", "name": "emit",
                       "inputs": {"runCommand": ["echo done"]}}],
    })


def _limit(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 20.0))


def _active(ssm, name: str, version: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status = ssm.describe_document(Name=name, DocumentVersion=version)["Document"]["Status"]
        if status == "Active":
            return
        if status == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"version {version} did not reach Active; it is {status!r}")
        time.sleep(1)


def _fails_with(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read was expected to be refused, it returned {reply!r}")


def _delete_doc(ssm, name: str) -> None:
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


def _read(ssm, name: str, **selector) -> tuple[str, str, str]:
    got = ssm.get_document(Name=name, **selector)
    return got["DocumentVersion"], got.get("VersionName", ""), json.loads(got["Content"])["description"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetDocument refuses a request carrying both DocumentVersion and VersionName, even when the
    two name the same version, while either selector alone reads exactly that version.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetDocument.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-docpair-")

    ssm.create_document(Name=name, Content=_payload("first build"), DocumentType="Command",
                        DocumentFormat="JSON", VersionName=_NAME_ONE,
                        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=name: _delete_doc(ssm, n))
    _active(ssm, name, "1", _limit(ctx, 60.0))
    ssm.update_document(Name=name, Content=_payload("second build"), DocumentVersion="$LATEST",
                        VersionName=_NAME_TWO)
    _active(ssm, name, "2", _limit(ctx, 60.0))

    want_one = ("1", _NAME_ONE, "first build")
    want_two = ("2", _NAME_TWO, "second build")
    by_name = _read(ssm, name, VersionName=_NAME_TWO)
    assert by_name == want_two, f"VersionName {_NAME_TWO!r} alone read {by_name!r}"
    by_number = _read(ssm, name, DocumentVersion="2")
    assert by_number == want_two, f"DocumentVersion 2 alone read {by_number!r}"
    other = _read(ssm, name, VersionName=_NAME_ONE)
    assert other == want_one, f"VersionName {_NAME_ONE!r} alone read {other!r}"

    same = _fails_with(lambda: ssm.get_document(Name=name, DocumentVersion="2",
                                                VersionName=_NAME_TWO))
    assert same == ("InvalidParameterCombinationException",
                    f"Either Document Version: 2 or Version Name: {_NAME_TWO} must be "
                    "specified but not both"), (
        f"the agreeing pair (2, {_NAME_TWO!r}) was answered {same!r}"
    )
    crossed = _fails_with(lambda: ssm.get_document(Name=name, DocumentVersion="1",
                                                   VersionName=_NAME_TWO))
    assert crossed == ("InvalidParameterCombinationException",
                       f"Either Document Version: 1 or Version Name: {_NAME_TWO} must be "
                       "specified but not both"), (
        f"the pair (1, {_NAME_TWO!r}) naming two versions was answered {crossed!r}"
    )

    # Neither refusal disturbed the document: the default read still serves version 1.
    assert _read(ssm, name) == want_one, f"the default read now returns {_read(ssm, name)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
