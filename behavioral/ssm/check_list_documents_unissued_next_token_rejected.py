"""list-documents-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-documents-unissued-next-token-rejected"
GROUP = "documents"
SERVICES = ["ssm"]

_SESSION_PREFS = (
    '{"schemaVersion": "1.0", "description": "Session preferences.",'
    ' "sessionType": "Standard_Stream", "inputs": {"idleSessionTimeout": "%d"}}'
)


def _cleanup_doc(ssm, name: str):
    def _go() -> None:
        try:
            ssm.delete_document(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDocument":
                raise

    return _go


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ListDocuments resumes from the NextToken it issued, but refuses a token it never issued with
    InvalidNextToken instead of answering a page.
    """
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("tok-")
    filters = [
        {"Key": "Owner", "Values": ["Self"]},
        {"Key": "tag:sim2real-token-set", "Values": [marker]},
    ]
    names = set()
    for minutes in (21, 22):
        name = ctx.unique_name("sim2real-tokdoc-")
        ssm.create_document(
            Name=name,
            Content=_SESSION_PREFS % minutes,
            DocumentType="Session",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-token-set", "Value": marker}],
        )
        ctx.on_cleanup(_cleanup_doc(ssm, name))
        names.add(name)

    # Positive control: the token ListDocuments issues resumes the listing at the next document.
    deadline = time.monotonic() + 90
    while True:
        first = ssm.list_documents(Filters=filters, MaxResults=1)
        got = [d["Name"] for d in first["DocumentIdentifiers"]]
        if got and first.get("NextToken"):
            break
        assert time.monotonic() < deadline, f"no first page with a token appeared: {first!r}"
        time.sleep(2)
    rest = []
    token = first["NextToken"]
    while token and len(rest) < 10:
        page = ssm.list_documents(Filters=filters, MaxResults=1, NextToken=token)
        rest.extend(d["Name"] for d in page["DocumentIdentifiers"])
        token = page.get("NextToken")
    assert sorted(got + rest) == sorted(names), (
        f"resuming from the issued token listed {got + rest!r}, expected {sorted(names)!r}"
    )

    forged = base64.b64encode(f"{marker}-not-a-real-cursor".encode()).decode()
    code, message = _refusal(
        lambda: ssm.list_documents(Filters=filters, MaxResults=1, NextToken=forged)
    )
    # AWS answers this refusal with an empty message.
    assert (code, message) == ("InvalidNextToken", ""), (
        f"an unissued NextToken answered {code!r} {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
