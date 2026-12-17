"""list-topic-rule-destinations-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-topic-rule-destinations-unissued-next-token-rejected"
GROUP = "rule-destinations"
SERVICES = ["iot"]

_PAGE_CAP = 40
_UNISSUED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtdG9rZW4"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _err(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _pages(iot, size: int | None) -> list[list[str]]:
    """Every page of ListTopicRuleDestinations as destination ARNs, following nextToken to the end."""
    pages: list[list[str]] = []
    kwargs = {} if size is None else {"maxResults": size}
    while True:
        resp = iot.list_topic_rule_destinations(**kwargs)
        pages.append([d["arn"] for d in resp.get("destinationSummaries", [])])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) >= _PAGE_CAP:
            raise AssertionError(f"ListTopicRuleDestinations still paging after {_PAGE_CAP} pages")
        kwargs["nextToken"] = token


def _delete_destination(iot, arn: str, budget_s: float = 60.0) -> None:
    """Delete the destination and wait until it no longer lists, so its URL's API outlives it."""
    try:
        iot.delete_topic_rule_destination(arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UnauthorizedException":
            raise
    deadline = time.monotonic() + budget_s
    while arn in {a for page in _pages(iot, None) for a in page}:
        if time.monotonic() > deadline:
            raise AssertionError(f"destination still listed {budget_s}s after its delete")
        time.sleep(2)


def _private_endpoint(ctx, apigw) -> str:
    """A REST API stage of the check's own that answers only SigV4-signed requests."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ruledest-"), tags={"sim2real": CHECK},
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="POST", authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.create_deployment(restApiId=api_id, stageName="hold")
    return ctx.api_url(api_id, "hold")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTopicRuleDestinations pages one at a time to the unpaged list with no item twice, and a
    nextToken it never issued is refused rather than read as the first page.
    """
    iot = ctx.client("iot")
    apigw = ctx.client("apigateway")
    base = _private_endpoint(ctx, apigw)

    own: list[str] = []
    for leg in ("north", "south"):
        url = f"{base}/{ctx.unique_name(leg + '-')}"
        dest = iot.create_topic_rule_destination(
            destinationConfiguration={"httpUrlConfiguration": {"confirmationUrl": url}}
        )["topicRuleDestination"]
        ctx.on_cleanup(_teardown(lambda a=dest["arn"]: _delete_destination(iot, a)))
        own.append(dest["arn"])

    deadline = time.monotonic() + 60
    while True:
        whole = [a for page in _pages(iot, None) for a in page]
        if set(own) <= set(whole):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged list never held both destinations; it held {len(whole)}")
        time.sleep(2)

    paged = _pages(iot, 1)
    flat = [a for page in paged for a in page]
    assert all(len(page) <= 1 for page in paged), f"a page exceeded maxResults=1: {paged!r}"
    assert len(flat) == len(set(flat)), f"a destination appeared on two pages: {paged!r}"
    assert set(whole) <= set(flat), (
        f"the paged walk missed {len(set(whole) - set(flat))} destination(s) the unpaged list held"
    )
    mine = [a for a in flat if a in own]
    assert sorted(mine) == sorted(own), f"the paged list holds {len(mine)} of the 2 created destinations"
    first = iot.list_topic_rule_destinations(maxResults=1)
    assert first.get("nextToken"), f"a one-item page over at least two destinations had no nextToken: {first!r}"

    got = _err(lambda: iot.list_topic_rule_destinations(maxResults=1, nextToken=_UNISSUED))
    assert got == ("InvalidRequestException", "Invalid nextToken"), f"an unissued nextToken was answered {got!r}"

    # The token the service issued, sent the same way, still resumes past the first page.
    resumed = iot.list_topic_rule_destinations(maxResults=1, nextToken=first["nextToken"])
    second = [d["arn"] for d in resumed["destinationSummaries"]]
    head = [d["arn"] for d in first["destinationSummaries"]]
    assert len(second) == 1 and second != head, (
        f"the issued token resumed at {second!r} after a first page of {head!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
