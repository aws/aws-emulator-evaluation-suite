"""grok-ipv6-five-captures-kept-sixth-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-ipv6-five-captures-kept-sixth-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

IPV6_LIMIT = 5

# Documentation-range addresses in full, compressed, link-local and IPv4-mapped forms.
ADDRESSES = [
    "2001:db8:3333:4444:5555:6666:7777:8888",
    "2001:db8::17",
    "fe80::1:2:3",
    "2001:db8:0:0:0:0:0:9",
    "::ffff:192.0.2.44",
    "2001:db8:aa::bb",
]


def _ipv6_grok(count: int) -> list[dict]:
    """A single grok processor whose match chains ``count`` IPV6 captures v1..vN."""
    match = " ".join("%{IPV6:v" + str(n) + "}" for n in range(1, count + 1))
    return [{"grok": {"match": match}}]


def _refused(call) -> tuple[str, str]:
    """The (code, message) a refused ``call`` raises; acceptance is a failure of the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {accepted!r}")


def _read_config(logs, group: str, want: list[dict]) -> list[dict]:
    """GetTransformer's config, re-read a few times until it equals ``want``."""
    seen = None
    for attempt in range(8):
        seen = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if seen == want:
            return seen
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return seen


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match may use IPV6 at most 5 times: five are stored and each captures its address,
    while a sixth IPV6 capture is refused with InvalidParameterException and nothing changes.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ipv6-grok-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _drop() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)

    five = _ipv6_grok(IPV6_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=five)
    stored = _read_config(logs, group, five)
    assert stored == five, f"GetTransformer returned {stored!r} after storing five IPV6 captures"

    line = " ".join(ADDRESSES[:IPV6_LIMIT])
    out = logs.test_transformer(transformerConfig=five, logEventMessages=[line])
    event = json.loads(out["transformedLogs"][0]["transformedEventMessage"])
    expected = {f"v{n + 1}": addr for n, addr in enumerate(ADDRESSES[:IPV6_LIMIT])}
    captured = {key: event.get(key) for key in expected}
    assert captured == expected, f"five IPV6 captures parsed {captured!r}, wanted {expected!r}"

    six = _ipv6_grok(IPV6_LIMIT + 1)
    want = ("InvalidParameterException",
            f"Pattern 'IPV6' is used more than the allowed limit of {IPV6_LIMIT} times")
    got = _refused(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=six))
    assert got == want, f"PutTransformer with six IPV6 captures answered {got!r}, wanted {want!r}"

    after = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert after == five, f"the refused update left the stored transformer as {after!r}"

    got = _refused(lambda: logs.test_transformer(
        transformerConfig=six, logEventMessages=[" ".join(ADDRESSES)]))
    assert got == want, f"TestTransformer with six IPV6 captures answered {got!r}, wanted {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
