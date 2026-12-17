"""update-unconfirmed-topic-rule-destination-to-disabled-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-unconfirmed-topic-rule-destination-to-disabled-rejected"
GROUP = "topic-rule-destinations"
SERVICES = ["iot"]


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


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


def _signed_only_url(ctx, apigw) -> str:
    """The URL of a REST API stage whose one method requires SigV4, refusing unsigned callers."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-trdst-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="ANY", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="ANY", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName="challenge")
    return ctx.api_url(api_id, "challenge")


def _summary(iot, arn: str):
    for page in iot.get_paginator("list_topic_rule_destinations").paginate():
        for item in page["destinationSummaries"]:
            if item["arn"] == arn:
                return item
    return None


def _read(iot, arn: str) -> dict:
    """GetTopicRuleDestination; a destination this new may read as denied for a moment."""
    for attempt in range(8):
        try:
            return iot.get_topic_rule_destination(arn=arn)["topicRuleDestination"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "UnauthorizedException" or attempt == 7:
                raise
        time.sleep(2)
    raise AssertionError("unreachable")


def _steady(iot, arn: str, *, newer_than=None, budget_s: float = 90.0) -> dict:
    """The destination once two Gets a poll apart match and it is listed with the same status."""
    deadline = time.monotonic() + budget_s
    prior = None
    while True:
        seen = _read(iot, arn)
        listed = _summary(iot, arn)
        stamp = seen.get("lastUpdatedAt")
        held = seen == prior and stamp is not None and listed is not None
        if held and listed.get("status") == seen["status"] and (newer_than is None or stamp > newer_than):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the destination never held still in {budget_s}s: {seen!r} / {listed!r}")
        prior = seen
        time.sleep(2)


def _delete_destination(iot, arn: str, budget_s: float = 120.0) -> None:
    try:
        iot.delete_topic_rule_destination(arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while _summary(iot, arn) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"the destination is still listed {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DISABLED is reachable only once confirmation completed: an unconfirmed destination's update
    to DISABLED is refused and it stays IN_PROGRESS, while re-sending its challenge is accepted.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_UpdateTopicRuleDestination.html
    """
    iot = ctx.client("iot")
    apigw = ctx.client("apigateway")
    url = _signed_only_url(ctx, apigw)
    arn = iot.create_topic_rule_destination(
        destinationConfiguration={"httpUrlConfiguration": {"confirmationUrl": url}}
    )["topicRuleDestination"]["arn"]
    ctx.on_cleanup(lambda a=arn: _delete_destination(iot, a))

    before = _steady(iot, arn)
    assert before["status"] == "IN_PROGRESS", f"the unconfirmed destination reads {before['status']!r}"

    want = "DISABLED"
    got = _error(lambda: iot.update_topic_rule_destination(arn=arn, status=want))
    refused = (
        "Invalid status transition. Cannot update a destination in 'IN_PROGRESS' status "
        f"to '{want}' status"
    )
    assert got == ("InvalidRequestException", refused), (
        f"updating an unconfirmed destination to {want} answered {got!r}"
    )

    after = _steady(iot, arn)
    assert after["status"] == "IN_PROGRESS", f"after the refused update the status is {after['status']!r}"
    assert after["lastUpdatedAt"] == before["lastUpdatedAt"], (
        f"the refused update moved lastUpdatedAt from {before['lastUpdatedAt']!r} to {after['lastUpdatedAt']!r}"
    )
    listed = _summary(iot, arn)
    assert listed is not None and listed["status"] == "IN_PROGRESS", (
        f"ListTopicRuleDestinations shows {listed!r} after the refused update"
    )

    iot.update_topic_rule_destination(arn=arn, status="IN_PROGRESS")
    resent = _steady(iot, arn, newer_than=before["lastUpdatedAt"])
    assert resent["status"] == "IN_PROGRESS", f"after the accepted re-send the status is {resent['status']!r}"
    assert resent["createdAt"] == before["createdAt"], (
        f"the re-send moved createdAt from {before['createdAt']!r} to {resent['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
