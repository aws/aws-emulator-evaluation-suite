"""grok-uripathparam-five-captures-kept-sixth-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-uripathparam-five-captures-kept-sixth-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

PATH_LIMIT = 5

# Paths with and without a query string, one per capture.
REQUESTS = [
    "/orders/17?expand=items",
    "/health",
    "/api/v2/users?page=3&size=10",
    "/static/app.js",
    "/search?q=blue",
    "/carts/9/lines?sort=asc",
]


def _path_grok(count: int) -> list[dict]:
    """One grok processor holding ``count`` URIPATHPARAM captures p1..pN separated by spaces."""
    match = " ".join("%{URIPATHPARAM:p" + str(n) + "}" for n in range(1, count + 1))
    return [{"grok": {"match": match}}]


def _refusal_of(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where a refusal was expected: {result!r}")


def _config_once_stored(logs, group: str, want: list[dict]) -> list[dict]:
    """The transformer config of ``group``, polled briefly until it reads as ``want``."""
    current = None
    for attempt in range(8):
        current = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if current == want:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return current


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """URIPATHPARAM may appear at most 5 times in one grok match: five are stored and split each
    path with its query, and a sixth is refused with InvalidParameterException, leaving the five.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-uripath-grok-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _remove_group() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_remove_group)

    at_limit = _path_grok(PATH_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_limit)
    kept = _config_once_stored(logs, group, at_limit)
    assert kept == at_limit, f"five URIPATHPARAM captures were stored as {kept!r}"

    sample = " ".join(REQUESTS[:PATH_LIMIT])
    tried = logs.test_transformer(transformerConfig=at_limit, logEventMessages=[sample])
    fields = json.loads(tried["transformedLogs"][0]["transformedEventMessage"])
    wanted = {f"p{n + 1}": path for n, path in enumerate(REQUESTS[:PATH_LIMIT])}
    parsed = {name: fields.get(name) for name in wanted}
    assert parsed == wanted, f"five URIPATHPARAM captures gave {parsed!r}, expected {wanted!r}"

    past_limit = _path_grok(PATH_LIMIT + 1)
    expected = ("InvalidParameterException",
                f"Pattern 'URIPATHPARAM' is used more than the allowed limit of {PATH_LIMIT} times")
    answer = _refusal_of(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                      transformerConfig=past_limit))
    assert answer == expected, f"PutTransformer with six URIPATHPARAM answered {answer!r}"

    still = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert still == at_limit, f"after the refusal GetTransformer reads {still!r}"

    answer = _refusal_of(lambda: logs.test_transformer(
        transformerConfig=past_limit, logEventMessages=[" ".join(REQUESTS)]))
    assert answer == expected, f"TestTransformer with six URIPATHPARAM answered {answer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
