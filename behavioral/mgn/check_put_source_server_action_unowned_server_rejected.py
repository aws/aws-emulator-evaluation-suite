"""put-source-server-action-unowned-server-rejected."""
from __future__ import annotations

import hashlib
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-source-server-action-unowned-server-rejected"
GROUP = "post-launch-actions"
SERVICES = ["mgn"]

_DOC_BODY = {
    "schemaVersion": "2.2",
    "description": "Writes a marker line on the launched instance.",
    "mainSteps": [
        {
            "action": "aws:runShellScript",
            "name": "marker",
            "inputs": {"runCommand": ["echo post-launch-marker"]},
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The ClientError ``fn`` raises; an unexpected success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _servers_named(mgn, server_id: str) -> list:
    seen = []
    token = None
    while True:
        kwargs = {"filters": {"sourceServerIDs": [server_id]}}
        if token:
            kwargs["nextToken"] = token
        page = mgn.describe_source_servers(**kwargs)
        seen += [s.get("sourceServerID") for s in page.get("items", [])]
        token = page.get("nextToken")
        if not token:
            return seen


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:mgn-initialized",
)
def run(ctx) -> None:
    """A well-formed post-launch action naming the caller's own document is refused for a
    source server id the account does not hold; listing actions for that id is refused the same
    way, and DescribeSourceServers lists no server under it.
    """
    mgn = ctx.client("mgn")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-psa-")
    server_id = "s-" + hashlib.sha256(label.encode()).hexdigest()[:17]

    doc_name = ctx.unique_name("sim2real-psa-doc-")
    ssm.create_document(
        Name=doc_name,
        Content=json.dumps(_DOC_BODY),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc_name), "InvalidDocument"))

    action = {
        "actionName": "marker-action",
        "documentIdentifier": doc_name,
        "documentVersion": "$DEFAULT",
        "order": 2001,
        "actionID": "markeraction1",
        "active": True,
        "timeoutSeconds": 120,
        "mustSucceedForCutover": False,
        "category": "VALIDATION",
    }

    exc = _refusal(lambda: mgn.put_source_server_action(sourceServerID=server_id, **action))
    err = exc.response["Error"]
    expected = f"Source server with Id: '{server_id}' was not found"
    assert (err["Code"], err.get("Message")) == ("ResourceNotFoundException", expected), (
        f"PutSourceServerAction on an id the account does not hold gave {err!r}"
    )
    assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404, (
        f"refusal status {exc.response['ResponseMetadata']['HTTPStatusCode']!r}, expected 404"
    )
    assert (exc.response.get("resourceId"), exc.response.get("resourceType")) == (
        server_id,
        "Source server",
    ), (
        "refusal names resource "
        f"{(exc.response.get('resourceId'), exc.response.get('resourceType'))!r}"
    )

    listing = _refusal(lambda: mgn.list_source_server_actions(sourceServerID=server_id))
    lerr = listing.response["Error"]
    assert (lerr["Code"], lerr.get("Message")) == ("ResourceNotFoundException", expected), (
        f"listing actions of the refused id gave {lerr!r}"
    )
    servers = _servers_named(mgn, server_id)
    assert servers == [], f"a source server appeared for the refused id: {servers!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
