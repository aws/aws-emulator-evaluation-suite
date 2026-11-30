"""grok-sixth-uriparam-in-one-match-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "grok-sixth-uriparam-in-one-match-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_LIMIT = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _query_grok(count: int) -> list:
    """One grok processor matching ``count`` space-separated query strings, q1..qN."""
    match = " ".join("%{URIPARAM:q" + str(n) + "}" for n in range(1, count + 1))
    return [{"grok": {"match": match}}]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One grok match may use URIPARAM five times: five install and split five query strings, a
    sixth is refused by PutTransformer and TestTransformer and leaves the installed config intact.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CloudWatch-Logs-Transformation-Configurable.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-grok-uri-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )

    at_limit = _query_grok(_LIMIT)
    logs.put_transformer(logGroupIdentifier=group, transformerConfig=at_limit)
    installed = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert installed == at_limit, f"GetTransformer returned {installed!r}, expected {at_limit!r}"

    queries = [f"?page={n}&sort=asc" for n in range(1, _LIMIT + 1)]
    dry = logs.test_transformer(transformerConfig=at_limit, logEventMessages=[" ".join(queries)])
    fields = json.loads(dry["transformedLogs"][0]["transformedEventMessage"])
    want = {f"q{n}": q for n, q in enumerate(queries, start=1)}
    assert fields == want, f"five URIPARAM captures should be {want!r}; got {fields!r}"

    over = _query_grok(_LIMIT + 1)
    expected = (
        "InvalidParameterException",
        f"Pattern 'URIPARAM' is used more than the allowed limit of {_LIMIT} times",
    )
    put = _refusal(lambda: logs.put_transformer(logGroupIdentifier=group, transformerConfig=over))
    assert put == expected, f"PutTransformer with six URIPARAM gave {put!r}, expected {expected!r}"

    after = logs.get_transformer(logGroupIdentifier=group)["transformerConfig"]
    assert after == at_limit, (
        f"a refused PutTransformer must leave the installed config as it was: {after!r}"
    )

    dry_over = _refusal(
        lambda: logs.test_transformer(transformerConfig=over, logEventMessages=[" ".join(queries)])
    )
    assert dry_over == expected, (
        f"TestTransformer with six URIPARAM gave {dry_over!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
