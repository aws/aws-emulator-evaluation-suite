"""list-topic-rule-destinations-item-agrees-with-get-topic-rule-destination."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topic-rule-destinations-item-agrees-with-get-topic-rule-destination"
GROUP = "topic-rule-destinations"
SERVICES = ["iot"]

_SHARED = ("arn", "createdAt", "lastUpdatedAt", "status", "statusReason")


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate-limited per account, so a throttled delete backs off and retries."""
    delay = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _iam_only_stage(ctx, apigw) -> tuple[str, str]:
    """A REST API stage whose only method demands SigV4, so an unsigned POST is refused."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-trdrel-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="ANY", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="ANY", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName="confirm")
    return api_id, ctx.api_url(api_id, "confirm")


def _listed(iot, arn: str):
    """The ListTopicRuleDestinations summary for ``arn``, read across every page, or None."""
    for page in iot.get_paginator("list_topic_rule_destinations").paginate():
        for item in page["destinationSummaries"]:
            if item["arn"] == arn:
                return item
    return None


def _got(iot, arn: str) -> dict:
    """GetTopicRuleDestination, retried while a just-created destination still reads as denied."""
    for attempt in range(8):
        try:
            return iot.get_topic_rule_destination(arn=arn)["topicRuleDestination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException" or attempt == 7:
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


def _agreeing_pair(iot, arn: str, *, after=None, budget_s: float = 90.0):
    """A list item read between two equal Gets taken a poll apart, so the destination held still.

    With ``after``, the pair must also show a lastUpdatedAt later than it.
    """
    deadline = time.monotonic() + budget_s
    previous = None
    while True:
        item = _listed(iot, arn)
        got = _got(iot, arn)
        settled = item is not None and got == previous and got.get("lastUpdatedAt") is not None
        if settled and (after is None or got["lastUpdatedAt"] > after):
            return item, got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no settled list/get pair for the destination in {budget_s}s; last {item!r} / {got!r}"
            )
        previous = got
        time.sleep(2)


def _drop_destination(iot, arn: str) -> None:
    """Delete the destination unless it is already gone from the listing; a gone one refuses deletes."""
    if _listed(iot, arn) is None:
        return
    iot.delete_topic_rule_destination(arn=arn)
    _wait_unlisted(iot, arn)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call on the deleted destination to be refused: {result!r}")


def _wait_unlisted(iot, arn: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        item = _listed(iot, arn)
        if item is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the destination is still listed {budget_s}s after its delete: {item!r}")
        time.sleep(2)


def _compare(item: dict, got: dict, url: str, label: str) -> None:
    for member in _SHARED:
        assert member in got, f"{label}: GetTopicRuleDestination carries no {member!r}: {sorted(got)!r}"
        assert item.get(member) == got[member], (
            f"{label}: ListTopicRuleDestinations {member}={item.get(member)!r} "
            f"but GetTopicRuleDestination {member}={got[member]!r}"
        )
    listed_url = item.get("httpUrlSummary", {}).get("confirmationUrl")
    got_url = got.get("httpUrlProperties", {}).get("confirmationUrl")
    assert listed_url == got_url == url, (
        f"{label}: confirmationUrl listed {listed_url!r}, got {got_url!r}, configured {url!r}"
    )


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListTopicRuleDestinations item agrees with GetTopicRuleDestination on arn, createdAt,
    lastUpdatedAt, status and statusReason, before and after a re-sent confirmation challenge;
    once deleted, the destination's reads and updates are denied.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_UpdateTopicRuleDestination.html
    """
    iot = ctx.client("iot")
    apigw = ctx.client("apigateway")
    _, url = _iam_only_stage(ctx, apigw)

    created = iot.create_topic_rule_destination(
        destinationConfiguration={"httpUrlConfiguration": {"confirmationUrl": url}}
    )["topicRuleDestination"]
    arn = created["arn"]
    ctx.on_cleanup(lambda a=arn: _drop_destination(iot, a))
    assert created["status"] == "IN_PROGRESS", f"a new HTTP destination answered status {created['status']!r}"

    item, got = _agreeing_pair(iot, arn)
    _compare(item, got, url, "after create")
    assert got["status"] == "IN_PROGRESS", (
        f"an unconfirmed destination reads status {got['status']!r}, expected IN_PROGRESS"
    )
    first_created, first_updated = got["createdAt"], got["lastUpdatedAt"]
    assert first_updated >= first_created, (
        f"lastUpdatedAt {first_updated!r} precedes createdAt {first_created!r}"
    )

    iot.update_topic_rule_destination(arn=arn, status="IN_PROGRESS")
    item2, got2 = _agreeing_pair(iot, arn, after=first_updated)
    _compare(item2, got2, url, "after the re-sent challenge")
    assert got2["createdAt"] == first_created, (
        f"re-sending the challenge moved createdAt from {first_created!r} to {got2['createdAt']!r}"
    )
    assert got2["status"] == "IN_PROGRESS", f"after the re-send the status is {got2['status']!r}"

    iot.delete_topic_rule_destination(arn=arn)
    _wait_unlisted(iot, arn)
    denied = ("UnauthorizedException", f"Access to TopicRuleDestination '{arn}' was denied")
    read = _refusal(lambda: iot.get_topic_rule_destination(arn=arn))
    assert read == denied, f"GetTopicRuleDestination on the deleted destination answered {read!r}"
    resend = _refusal(lambda: iot.update_topic_rule_destination(arn=arn, status="IN_PROGRESS"))
    assert resend == denied, f"UpdateTopicRuleDestination on the deleted destination answered {resend!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
