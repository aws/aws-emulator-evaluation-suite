"""send-command-stale-document-hash-rejected."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-stale-document-hash-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]


def _content(word: str) -> str:
    """A Command document whose one step prints ``word``."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints a word.",
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "sayWord",
            "inputs": {"runCommand": [f"echo {word}"]},
        }],
    })


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_document(ssm, name):
    try:
        ssm.delete_document(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise


def _command_ids(ssm, document):
    """Ids of every command run from ``document``, following NextToken."""
    ids, token = set(), None
    while True:
        kwargs = {"Filters": [{"key": "DocumentName", "value": document}]}
        if token:
            kwargs["NextToken"] = token
        page = ssm.list_commands(**kwargs)
        ids.update(c["CommandId"] for c in page["Commands"])
        token = page.get("NextToken")
        if not token:
            return ids


def _settled_ids(ctx, ssm, document, expected, sent_at):
    """Command ids for ``document`` once every expected command is listed, read again over a
    hold of three times that listing latency (5 to 60 s) so a late-indexed stray surfaces.
    """
    deadline = sent_at + min(120.0, ctx.time_left() - 30)
    while True:
        listed = _command_ids(ssm, document)
        if expected <= listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    if not expected <= listed:
        return listed
    hold = min(60.0, max(5.0, 3 * (time.monotonic() - sent_at)))
    hold_until = time.monotonic() + hold
    while listed == expected and time.monotonic() < hold_until:
        time.sleep(2)
        listed = _command_ids(ssm, document)
    return listed


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A document's Sha256 hash is the digest of the content sent; SendCommand pinned to that
    hash runs, while one pinned to the hash of content the document never held is refused.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-cmdhash-")
    body = _content("alpha")
    created = ssm.create_document(
        Name=doc, Content=body, DocumentType="Command", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DocumentDescription"]
    ctx.on_cleanup(lambda n=doc: _drop_document(ssm, n))
    assert created["HashType"] == "Sha256", f"document hash type is {created['HashType']!r}"

    described = ssm.describe_document(Name=doc)["Document"]
    assert described["Hash"] == _sha256(body), (
        f"DescribeDocument Hash {described['Hash']!r} is not the SHA-256 of the content sent"
    )

    target = [{"Key": "tag:" + ctx.unique_name("sim2real-none-"), "Values": [ctx.unique_name("v-")]}]
    stale = _sha256(_content("beta"))
    got = _refusal(lambda: ssm.send_command(
        DocumentName=doc, DocumentHash=stale, DocumentHashType="Sha256", Targets=target,
    ))
    assert got == ("InvalidDocument", "Document hash does not match"), f"stale hash gave {got!r}"

    sent_at = time.monotonic()
    accepted = ssm.send_command(
        DocumentName=doc, DocumentHash=_sha256(body), DocumentHashType="Sha256", Targets=target,
    )["Command"]
    assert accepted["DocumentName"] == doc, f"command names {accepted['DocumentName']!r}"

    # The accepted send follows the refusal, so once it is listed any stray is indexable too.
    want = {accepted["CommandId"]}
    listed = _settled_ids(ctx, ssm, doc, want, sent_at)
    assert listed == want, (
        f"ListCommands for the document holds {len(listed)} command(s), "
        f"accepted present={accepted['CommandId'] in listed}; expected the accepted one alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
