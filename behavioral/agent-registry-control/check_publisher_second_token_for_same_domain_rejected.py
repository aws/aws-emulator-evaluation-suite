"""publisher-second-token-for-same-domain-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publisher-second-token-for-same-domain-rejected"
GROUP = "publishers"
SERVICES = ["agent-registry-control"]

_GONE_CAP_S = 90.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _for_domain(arc, domain) -> list:
    """ARNs of every listed publisher whose domain is ``domain``, across all pages."""
    arns, token = [], None
    for _ in range(50):
        kw = {"maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = arc.list_publishers(**kw)
        arns += [p["publisherArn"] for p in page["items"] if p["value"].get("domain") == domain]
        token = page.get("nextToken")
        if not token:
            return arns
    raise AssertionError("ListPublishers kept returning a nextToken after 50 pages")


def _wait_gone(ctx, arc, arn) -> None:
    """Poll GetPublisher until ``arn`` is not found, within the runner's remaining time."""
    left = ctx.time_left()
    budget = _GONE_CAP_S if left is None else max(5.0, min(_GONE_CAP_S, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            arc.get_publisher(publisherArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted publisher still readable after {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An account holds one publisher per domain: repeating the client token returns the same
    publisher, a new token for the domain is a ConflictException, and it succeeds once that one is gone.
    """
    arc = ctx.client("agent-registry-control")
    domain = f"{ctx.unique_name('sim2real-behav-dup-').lower()}.example.com"
    first_token, second_token = f"first-{uuid.uuid4()}", f"second-{uuid.uuid4()}"

    first = arc.create_publisher(value={"domain": domain}, clientToken=first_token,
                                 tags={"sim2real": CHECK})
    arn = first["publisherArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: arc.delete_publisher(publisherArn=a),
                             "ResourceNotFoundException"))

    replay = arc.create_publisher(value={"domain": domain}, clientToken=first_token,
                                  tags={"sim2real": CHECK})
    assert replay["publisherArn"] == arn, "repeating the client token created a second publisher"
    assert replay["createdAt"] == first["createdAt"], (
        f"the replayed request reports createdAt {replay['createdAt']!r}, not {first['createdAt']!r}"
    )

    refused = _refusal(lambda: arc.create_publisher(
        value={"domain": domain}, clientToken=second_token, tags={"sim2real": CHECK}))
    assert refused == ("ConflictException",
                       "This account already has an identifier for this value."), (
        f"a second client token for the same domain gave {refused!r}"
    )
    listed = _for_domain(arc, domain)
    assert listed == [arn], f"the domain lists {len(listed)} publisher(s), expected only the first"

    arc.delete_publisher(publisherArn=arn)
    _wait_gone(ctx, arc, arn)

    second = arc.create_publisher(value={"domain": domain}, clientToken=second_token,
                                  tags={"sim2real": CHECK})
    second_arn = second["publisherArn"]
    ctx.on_cleanup(_teardown(lambda a=second_arn: arc.delete_publisher(publisherArn=a),
                             "ResourceNotFoundException"))
    assert second_arn != arn, "the second token returned the deleted publisher"
    assert second["status"] == "ACTION_REQUIRED", f"second publisher status {second['status']!r}"
    assert second["value"] == {"domain": domain}, f"second publisher value {second['value']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
