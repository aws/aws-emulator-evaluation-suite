"""curation-policy-publish-with-stale-revision-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "curation-policy-publish-with-stale-revision-rejected"
GROUP = "curation-policies"
SERVICES = ["context"]

_DOC = ('forbid (principal, action == AWS::Context::Action::"PublishChangeSet", '
        'resource is AWS::Context::ChangeSet);')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Publishing a curation policy with a revisionId an edit has superseded is refused, echoing the
    revision sent, and publishes nothing; publishing the current revision yields version 1.
    """
    cx = ctx.client("context")
    name = ctx.unique_name("sim2real-behav-ctx-stale-")[:63]
    created = cx.create_curation_policy(name=name, description="first draft",
                                        policyDocument=_DOC, tags={"sim2real": CHECK})
    pid = created["id"]
    ctx.on_cleanup(_teardown(lambda: cx.delete_curation_policy(curationPolicyId=pid),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"pol-[0-9a-f]{32}", pid), f"policy id {pid!r} is not pol-<32 hex>"
    stale = created["revisionId"]
    assert re.fullmatch(r"[\x21-\x7e]{1,64}", stale), f"revisionId {stale!r} is off its pattern"

    edited = cx.update_curation_policy(curationPolicyId=pid, revisionId=stale,
                                       description="second draft")
    current = edited["revisionId"]
    assert current != stale, "an edit of the working copy kept its revisionId"

    code, msg = _error(lambda: cx.create_curation_policy_version(curationPolicyId=pid,
                                                                 revisionId=stale))
    assert (code, msg) == ("ConflictException",
                           f"Revision conflict on policy {pid} (expected revisionId={stale})"), (
        f"publishing with a superseded revisionId gave {(code, msg)!r}")
    still = cx.get_curation_policy(curationPolicyId=pid)
    assert still["status"] == "DRAFT", f"after the refused publish the policy is {still['status']!r}"
    assert "lastPublishedVersion" not in still, (
        f"the refused publish left lastPublishedVersion {still.get('lastPublishedVersion')!r}")

    ok = cx.create_curation_policy_version(curationPolicyId=pid, revisionId=current)
    assert (ok["status"], ok["lastPublishedVersion"]) == ("ACTIVE", "1"), (
        f"publishing the current revision gave {(ok['status'], ok.get('lastPublishedVersion'))!r}")
    v1 = cx.get_curation_policy(curationPolicyId=pid, version="1")
    assert v1["description"] == "second draft", (
        f"version 1 holds description {v1['description']!r}, not the edit")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
