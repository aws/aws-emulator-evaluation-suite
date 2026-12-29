"""grok-ciscomac-twenty-captures-kept-twenty-first-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-ciscomac-twenty-captures-kept-twenty-first-rejected"
GROUP = "transformer"
SERVICES = ["logs"]

MAC_LIMIT = 20


def _dotted_macs(count: int) -> list[str]:
    """``count`` distinct MAC addresses written in the 4-4-4 dotted hexadecimal form."""
    return [f"0000.5e00.53{n:02x}" for n in range(1, count + 1)]


def _mac_grok(count: int) -> list[dict]:
    """A grok processor with ``count`` CISCOMAC captures m1..mN joined by spaces."""
    parts = ["%{CISCOMAC:m" + str(n) + "}" for n in range(1, count + 1)]
    return [{"grok": {"match": " ".join(parts)}}]


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` raised by ``call``; returning normally fails the check."""
    try:
        value = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {value!r}")


def _await_config(logs, group: str, want: list[dict]) -> list[dict]:
    """Reads ``group``'s transformer config up to eight times until it matches ``want``."""
    config = None
    for attempt in range(8):
        config = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
        if config == want:
            break
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    return config


@tags("axis:rejection", "cap:c2", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A grok match holds at most 20 patterns in total: twenty CISCOMAC captures are stored and
    each takes its dotted MAC, and a twenty-first pattern, CISCOMAC or WORD, is refused with the
    same InvalidParameterException, the twenty kept.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ciscomac-grok-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})

    def _undo_group() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_undo_group)

    limit_config = _mac_grok(MAC_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=limit_config)
    read = _await_config(logs, group, limit_config)
    assert read == limit_config, f"twenty CISCOMAC captures were stored as {read!r}"

    macs = _dotted_macs(MAC_LIMIT)
    tested = logs.test_transformer(transformerConfig=limit_config,
                                   logEventMessages=[" ".join(macs)])
    body = json.loads(tested["transformedLogs"][0]["transformedEventMessage"])
    want = {f"m{n + 1}": mac for n, mac in enumerate(macs)}
    have = {k: body.get(k) for k in want}
    assert have == want, f"twenty CISCOMAC captures yielded {have!r}, expected {want!r}"

    beyond = _mac_grok(MAC_LIMIT + 1)
    expected = ("InvalidParameterException",
                f"Grok parser supports a maximum of {MAC_LIMIT} patterns")
    answer = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group,
                                                   transformerConfig=beyond))
    assert answer == expected, f"PutTransformer with 21 CISCOMAC captures answered {answer!r}"

    remains = logs.get_transformer(logGroupIdentifier=group).get("transformerConfig")
    assert remains == limit_config, f"after the refusal the transformer reads {remains!r}"

    answer = _refusal(lambda: logs.test_transformer(
        transformerConfig=beyond, logEventMessages=[" ".join(_dotted_macs(MAC_LIMIT + 1))]))
    assert answer == expected, f"TestTransformer with 21 CISCOMAC captures answered {answer!r}"

    mixed = [{"grok": {"match": limit_config[0]["grok"]["match"] + " %{WORD:w}"}}]
    answer = _refusal(lambda: logs.test_transformer(
        transformerConfig=mixed, logEventMessages=[" ".join(macs) + " tail"]))
    assert answer == expected, f"20 CISCOMAC and one WORD capture answered {answer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
