"""publisher-lifecycle-lists-until-deleted."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publisher-lifecycle-lists-until-deleted"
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


def _listed(arc) -> dict:
    """Every publisher ListPublishers returns, keyed by ARN, across all pages."""
    found, token = {}, None
    for _ in range(50):
        kw = {"maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = arc.list_publishers(**kw)
        for item in page["items"]:
            found[item["publisherArn"]] = item
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListPublishers kept returning a nextToken after 50 pages")


def _until(ctx, probe, what):
    """probe() until it returns something truthy, within the runner's remaining time."""
    left = ctx.time_left()
    budget = _GONE_CAP_S if left is None else max(5.0, min(_GONE_CAP_S, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget:.0f}s")
        time.sleep(2)


def _not_found(arc, arn):
    """The (code, message) GetPublisher answers once ``arn`` is gone, else None."""
    try:
        got = arc.get_publisher(publisherArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        raise
    assert got["status"] == "ACTION_REQUIRED", (
        f"a deleted publisher read back as {got['status']!r}"
    )
    return None


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new publisher for an unverified domain is ACTION_REQUIRED with a DNS challenge, reads back
    and lists with the same identity, and once deleted is not found, unlisted and its domain free.
    """
    arc = ctx.client("agent-registry-control")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    account = caller.split(":")[4]
    domain = f"{ctx.unique_name('sim2real-behav-pub-').lower()}.example.com"

    created = arc.create_publisher(value={"domain": domain}, tags={"sim2real": CHECK})
    arn = created["publisherArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: arc.delete_publisher(publisherArn=a),
                             "ResourceNotFoundException"))
    shape = rf"^arn:aws[a-z-]*:agent-registry::{account}:publisher/domain/{re.escape(domain)}/[0-9a-f]+$"
    assert re.match(shape, arn), f"publisher ARN {arn!r} does not name this account and domain"
    assert created["status"] == "ACTION_REQUIRED", f"new publisher status {created['status']!r}"
    assert created["value"] == {"domain": domain}, f"value echoed as {created['value']!r}"
    assert created["identifierType"] == "DOMAIN", f"identifierType {created['identifierType']!r}"
    challenge = created["domainChallenge"]
    assert challenge["recordName"] == f"_acme-challenge.{domain}", (
        f"challenge record name {challenge['recordName']!r} is not under the domain"
    )
    assert re.fullmatch(r"aws-ard:[A-Za-z0-9_-]+", challenge["recordValue"]), (
        f"challenge record value ({len(challenge['recordValue'])} characters) is not "
        "aws-ard: followed by a base64url token"
    )
    assert created["tags"] == {"sim2real": CHECK}, f"tags echoed as {created['tags']!r}"

    got = arc.get_publisher(publisherArn=arn)
    for key in ("publisherArn", "status", "value", "identifierType", "domainChallenge",
                "createdAt", "tags"):
        assert got[key] == created[key], (
            f"GetPublisher {key} {got[key]!r} differs from CreatePublisher's {created[key]!r}"
        )
    assert got["updatedAt"] >= got["createdAt"], (
        f"updatedAt {got['updatedAt']!r} precedes createdAt {got['createdAt']!r}"
    )

    listed = _listed(arc)
    assert arn in listed, f"ListPublishers omits the new publisher ({len(listed)} listed)"
    summary = listed[arn]
    assert summary["status"] == "ACTION_REQUIRED", f"listed status {summary['status']!r}"
    assert summary["value"] == {"domain": domain}, f"listed value {summary['value']!r}"
    assert summary["createdAt"] == created["createdAt"], (
        f"listed createdAt {summary['createdAt']!r} != {created['createdAt']!r}"
    )

    deleted = arc.delete_publisher(publisherArn=arn)
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeletePublisher answered HTTP {deleted['ResponseMetadata']['HTTPStatusCode']}"
    )
    gone = _until(ctx, lambda: _not_found(arc, arn), "GetPublisher not-found after delete")
    assert gone == ("ResourceNotFoundException", "Publisher not found."), (
        f"reading the deleted publisher gave {gone!r}"
    )
    _until(ctx, lambda: arn not in _listed(arc), "the deleted publisher leaving ListPublishers")
    again = _refusal(lambda: arc.delete_publisher(publisherArn=arn))
    assert again == ("ResourceNotFoundException", "Publisher not found."), (
        f"deleting the deleted publisher again gave {again!r}"
    )

    reused = arc.create_publisher(value={"domain": domain}, tags={"sim2real": CHECK})
    reused_arn = reused["publisherArn"]
    ctx.on_cleanup(_teardown(lambda a=reused_arn: arc.delete_publisher(publisherArn=a),
                             "ResourceNotFoundException"))
    assert re.match(shape, reused_arn), f"re-created publisher ARN {reused_arn!r} has the wrong form"
    assert reused_arn != arn, "re-creating the domain returned the deleted publisher's ARN"
    assert reused["status"] == "ACTION_REQUIRED", f"re-created publisher status {reused['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
