"""update-collaboration-whitespace-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-collaboration-whitespace-name-rejected"
GROUP = "collaboration-update"
SERVICES = ["cleanrooms"]

# The model's UUID shape for Clean Rooms resource ids.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# CollaborationName's documented pattern, as the refusal quotes it.
_NAME_PATTERN = r"(?!\s*$)[\u0020-\uD7FF\uE000-\uFFFD\uD800\uDBFF-\uDC00\uDFFF\t]*"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the update to be refused, but it returned {result!r}")


def _delete_collaboration(cr, cid: str) -> None:
    """Delete the collaboration; AWS answers a gone one with this exact refusal."""
    try:
        cr.delete_collaboration(collaborationIdentifier=cid)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) == ("AccessDeniedException", f"No such collaboration: {cid}"):
            return
        raise


def _summary_name(cr, cid: str):
    """The name ListCollaborations shows for ``cid``, or None when it is not listed."""
    for page in cr.get_paginator("list_collaborations").paginate():
        for summary in page["collaborationList"]:
            if summary["id"] == cid:
                return summary["name"]
    return None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateCollaboration refuses a whitespace-only name and keeps the old one, while a
    real new name is stored and the description it omits is left as it was.
    """
    cr = ctx.client("cleanrooms")
    name = ctx.unique_name("sim2real-behav-cr-ws-")
    description = "kept across a name-only update"

    collab_id = cr.create_collaboration(
        name=name,
        description=description,
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="namer",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(lambda cid=collab_id: _delete_collaboration(cr, cid))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a UUID ({len(collab_id)} chars)"

    blank = "   "
    code, message = _refusal(
        lambda: cr.update_collaboration(collaborationIdentifier=collab_id, name=blank)
    )
    detail = (
        f"Value '{blank}' at 'name' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_NAME_PATTERN}"
    )
    assert code == "ValidationException", f"a whitespace-only name was refused with {code!r}"
    assert message == f"The following request parameter is invalid: {detail}.", (
        f"refusal message was {message!r}"
    )
    kept = cr.get_collaboration(collaborationIdentifier=collab_id)["collaboration"]
    assert kept["name"] == name, f"the refused update still changed the name to {kept['name']!r}"

    renamed = f"{name}-edited"
    cr.update_collaboration(collaborationIdentifier=collab_id, name=renamed)
    stored = cr.get_collaboration(collaborationIdentifier=collab_id)["collaboration"]
    assert (stored["name"], stored.get("description")) == (renamed, description), (
        f"after a name-only update name/description read {(stored['name'], stored.get('description'))!r}"
    )

    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    listed = _summary_name(cr, collab_id)
    while listed != renamed:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListCollaborations kept showing the name {listed!r}")
        time.sleep(2)
        listed = _summary_name(cr, collab_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
