"""grok-urn-twenty-captures-kept-twenty-first-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-urn-twenty-captures-kept-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

URN_LIMIT = 20


def _urns(count: int) -> list[str]:
    """``count`` distinct URNs under the example namespace."""
    return [f"urn:example:asset-{n}" for n in range(1, count + 1)]


def _urn_grok(count: int) -> list[dict]:
    """A grok processor matching ``count`` URN captures named u1..uN, space separated."""
    return [{"grok": {"match": " ".join("%{URN:u" + str(n) + "}" for n in range(1, count + 1))}}]


def _rejection(call) -> tuple[str, str]:
    """The ``(code, message)`` ``call`` is refused with; if it succeeds the check fails."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected but the call returned {reply!r}")


def _stored_config(logs, group: str, want: list[dict]) -> list[dict]:
    """GetTransformer's config for ``group``, polled a bounded number of times for ``want``."""
    found = None
    for attempt in range(8):
        found = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if found == want:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return found


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match holds at most 20 patterns in total: twenty URN captures are stored and each
    captures its URN, and a twenty-first pattern, URN or WORD, is refused with the same
    InvalidParameterException while the twenty stay stored.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-urn-grok-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _delete_group() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_group)

    twenty = _urn_grok(URN_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=twenty)
    held = _stored_config(logs, group, twenty)
    assert held == twenty, f"twenty URN captures read back as {held!r}"

    names = _urns(URN_LIMIT)
    result = logs.test_transformer(transformerConfig=twenty, logEventMessages=[" ".join(names)])
    doc = json.loads(result["transformedLogs"][0]["transformedEventMessage"])
    expect = {f"u{n + 1}": urn for n, urn in enumerate(names)}
    got = {k: doc.get(k) for k in expect}
    assert got == expect, f"twenty URN captures parsed {got!r}, expected {expect!r}"

    over = _urn_grok(URN_LIMIT + 1)
    refusal = ("InvalidParameterException",
               f"Grok parser supports a maximum of {URN_LIMIT} patterns")
    seen = _rejection(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                   transformerConfig=over))
    assert seen == refusal, f"PutTransformer with 21 URN captures answered {seen!r}"

    unchanged = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert unchanged == twenty, f"the refused update left the transformer as {unchanged!r}"

    seen = _rejection(lambda: logs.test_transformer(
        transformerConfig=over, logEventMessages=[" ".join(_urns(URN_LIMIT + 1))]))
    assert seen == refusal, f"TestTransformer with 21 URN captures answered {seen!r}"

    mixed = [{"grok": {"match": twenty[0]["grok"]["match"] + " %{WORD:w}"}}]
    seen = _rejection(lambda: logs.test_transformer(
        transformerConfig=mixed, logEventMessages=[" ".join(names) + " tail"]))
    assert seen == refusal, f"TestTransformer with 20 URN and one WORD capture answered {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
