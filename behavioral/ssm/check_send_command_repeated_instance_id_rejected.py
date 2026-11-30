"""send-command-repeated-instance-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-repeated-instance-id-rejected"
GROUP = "run-command"
SERVICES = ["ssm"]

# A well-formed node id that names no node; the refusal is decided before any node is reached.
_NODE = "i-1234567890abcdef0"

_DOC = json.dumps({
    "schemaVersion": "2.2",
    "description": "Reports the host name.",
    "mainSteps": [{
        "action": "aws:runShellScript",
        "name": "hostName",
        "inputs": {"runCommand": ["hostname"]},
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
    """SendCommand listing the same managed node id twice in InstanceIds is refused
    DuplicateInstanceId and records no command, while a tag-targeted send is accepted.
    """
    ssm = ctx.client("ssm")
    doc = ctx.unique_name("sim2real-dupnode-")
    ssm.create_document(
        Name=doc, Content=_DOC, DocumentType="Command", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=doc: _drop_document(ssm, n))

    got = _refusal(lambda: ssm.send_command(DocumentName=doc, InstanceIds=[_NODE, _NODE]))
    assert got == ("DuplicateInstanceId", "Duplicate instanceIds not allowed."), (
        f"a repeated InstanceIds entry gave {got!r}"
    )

    # The same id listed once passes the repetition rule and is refused only as an unknown node.
    once = _refusal(lambda: ssm.send_command(DocumentName=doc, InstanceIds=[_NODE]))
    assert once == ("InvalidInstanceId", "Instances not in a valid state for account"), (
        f"the id listed once gave {once!r}"
    )

    # A tag pair no resource carries: accepted, recorded, and reaching no managed node.
    target = [{"Key": "tag:" + ctx.unique_name("sim2real-none-"), "Values": [ctx.unique_name("v-")]}]
    sent_at = time.monotonic()
    control = ssm.send_command(DocumentName=doc, Targets=target)["Command"]
    assert control["DocumentName"] == doc, f"control command names {control['DocumentName']!r}"

    # The control is sent after both refusals, so once it is listed any stray is indexable too.
    want = {control["CommandId"]}
    listed = _settled_ids(ctx, ssm, doc, want, sent_at)
    assert listed == want, (
        f"ListCommands for the document holds {len(listed)} command(s), "
        f"control present={control['CommandId'] in listed}; expected the control alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
