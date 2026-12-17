"""curation-policy-update-token-reuse-refused."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "curation-policy-update-token-reuse-refused"
GROUP = "curation-policies"
SERVICES = ["context"]

_ID = re.compile(r"^pol-[a-z0-9]+(-[a-z0-9]+)*$")
_REV = re.compile(r"[\x21-\x7E]{1,64}")
_RULE = (
    "forbid (\n  principal,\n  action == AWS::Context::Action::\"PublishChangeSet\",\n"
    "  resource is AWS::Context::ChangeSet\n);"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rev(step, body):
    """The revisionId ``body`` carries, asserted to be 1-64 printable ASCII characters."""
    rev = body.get("revisionId")
    assert isinstance(rev, str) and _REV.fullmatch(rev), f"{step} revisionId {rev!r} is not a revision"
    return rev


def _undo_policy(ctx_client, policy_id):
    def undo() -> None:
        try:
            ctx_client.delete_curation_policy(curationPolicyId=policy_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateCurationPolicy retry with the same clientToken and parameters returns the current
    policy without a new revision; the same token with other parameters is a ValidationException
    and leaves the working copy as the first update wrote it.
    """
    cx = ctx.client("context")
    name = ctx.unique_name("sim2real-behav-ctx-tok-")
    made = cx.create_curation_policy(
        clientToken=str(uuid.uuid4()), name=name, policyDocument=_RULE, description="first text"
    )
    policy_id = made["id"]
    ctx.on_cleanup(_undo_policy(cx, policy_id))
    assert _ID.match(policy_id), f"CreateCurationPolicy id {policy_id!r} is not a policy id"
    rev_made = _rev("CreateCurationPolicy", made)

    token = str(uuid.uuid4())
    first = cx.update_curation_policy(
        clientToken=token, curationPolicyId=policy_id, revisionId=rev_made,
        description="second text",
    )
    assert first["description"] == "second text", f"update wrote {first['description']!r}"
    rev_first = _rev("UpdateCurationPolicy", first)
    assert rev_first != rev_made, "the update kept the revisionId it was sent"

    replay = cx.update_curation_policy(
        clientToken=token, curationPolicyId=policy_id, revisionId=rev_made,
        description="second text",
    )
    assert replay["revisionId"] == rev_first, (
        "a same-token same-parameter retry advanced the revision instead of returning the policy"
    )
    returned = {k: replay.get(k) for k in ("id", "arn", "name", "description", "status", "updatedAt")}
    wrote = {k: first.get(k) for k in returned}
    assert returned == wrote and returned["id"] == policy_id, (
        f"the same-token retry returned {returned!r}, not the policy the first update wrote {wrote!r}"
    )

    code, message = _refusal(
        lambda: cx.update_curation_policy(
            clientToken=token, curationPolicyId=policy_id, revisionId=rev_made,
            description="third text",
        )
    )
    assert code == "ValidationException", f"token reuse with other parameters gave {code!r}"
    assert message == (
        "Invalid value for `clientToken`: the clientToken was already used with a different "
        "request. Reuse a token only to retry an identical request; send a new token to make a "
        "different change to this curation policy."
    ), f"token reuse message was {message!r}"

    after = cx.get_curation_policy(curationPolicyId=policy_id)
    assert (after["description"], after["revisionId"]) == ("second text", rev_first), (
        f"the refused retry changed the working copy: {after['description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
