"""send-command-unminted-document-version-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-unminted-document-version-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]


def _shell_doc(line: str) -> str:
    """A Command document whose single step prints ``line``."""
    return json.dumps({
        "schemaVersion": "2.2",
        "description": "Prints one line.",
        "mainSteps": [{
            "action": "aws:runShellScript",
            "name": "printLine",
            "inputs": {"runCommand": [f"echo {line}"]},
        }],
    })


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


def _commands_for(ssm, document):
    """Every command whose DocumentName is ``document``, following NextToken."""
    found, token = [], None
    while True:
        kwargs = {"Filters": [{"key": "DocumentName", "value": document}]}
        if token:
            kwargs["NextToken"] = token
        page = ssm.list_commands(**kwargs)
        found.extend(page["Commands"])
        token = page.get("NextToken")
        if not token:
            return found


def _settled_versions(ctx, ssm, document, expected, sent_at):
    """CommandId to DocumentVersion for ``document`` once every expected command is listed,
    read again over a hold of three times that listing latency (5 to 60 s).
    """
    def read():
        return {c["CommandId"]: c["DocumentVersion"] for c in _commands_for(ssm, document)}

    deadline = sent_at + min(120.0, ctx.time_left() - 30)
    while True:
        listed = read()
        if expected.keys() <= listed.keys() or time.monotonic() > deadline:
            break
        time.sleep(2)
    if not expected.keys() <= listed.keys():
        return listed
    hold = min(60.0, max(5.0, 3 * (time.monotonic() - sent_at)))
    hold_until = time.monotonic() + hold
    while listed == expected and time.monotonic() < hold_until:
        time.sleep(2)
        listed = read()
    return listed


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendCommand naming a document version not yet created is refused InvalidDocumentVersion
    and records no command; once UpdateDocument mints that version the identical call runs it.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-cmdver-")
    created = ssm.create_document(
        Name=doc, Content=_shell_doc("first"), DocumentType="Command", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=doc: _drop_document(ssm, n))
    assert created["DocumentDescription"]["DocumentVersion"] == "1", created["DocumentDescription"]

    # A tag pair no resource carries: the command is recorded but reaches no managed node.
    target = [{"Key": "tag:" + ctx.unique_name("sim2real-none-"), "Values": [ctx.unique_name("v-")]}]

    def send_version_two():
        return ssm.send_command(DocumentName=doc, DocumentVersion="2", Targets=target)

    # SendCommand answers this code with an empty message.
    got = _refusal(send_version_two)
    assert got == ("InvalidDocumentVersion", ""), (
        f"SendCommand at an uncreated version gave {got!r}"
    )

    # The legal neighbour: the version that does exist is accepted.
    first = ssm.send_command(DocumentName=doc, DocumentVersion="1", Targets=target)["Command"]
    assert first["DocumentVersion"] == "1", f"version-1 command echoed {first['DocumentVersion']!r}"

    updated = ssm.update_document(
        Name=doc, Content=_shell_doc("second"), DocumentVersion="$LATEST"
    )["DocumentDescription"]
    assert updated["DocumentVersion"] == "2", f"UpdateDocument minted {updated['DocumentVersion']!r}"

    sent_at = time.monotonic()
    second = send_version_two()["Command"]
    assert second["DocumentVersion"] == "2", f"version-2 command echoed {second['DocumentVersion']!r}"

    # Both accepted sends follow the refusal, so once they are listed any stray is indexable too.
    want = {first["CommandId"]: "1", second["CommandId"]: "2"}
    listed = _settled_versions(ctx, ssm, doc, want, sent_at)
    assert listed == want, (
        f"ListCommands for the document holds {sorted(listed.values())!r} versions over "
        f"{len(listed)} command(s); expected exactly one at version 1 and one at version 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
