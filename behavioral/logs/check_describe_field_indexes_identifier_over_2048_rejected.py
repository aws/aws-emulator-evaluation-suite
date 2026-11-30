"""describe-field-indexes-identifier-over-2048-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-field-indexes-identifier-over-2048-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_NAME_MAX = 512
_IDENTIFIER_MAX = 2048
_FIELD = "orderRef"


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _indexed_fields(logs, identifier: str) -> list:
    found = logs.describe_field_indexes(logGroupIdentifiers=[identifier])["fieldIndexes"]
    return sorted(i["fieldIndexName"] for i in found)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeFieldIndexes reports an indexed field for a log group's ARN, and refuses a request whose
    list adds an identifier over 2048 characters or naming a group over 512 characters.
    """
    logs = ctx.client("logs")
    # The SDK checks lengths locally; the raw client lets the service judge each identifier.
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    group = ctx.unique_name("sim2real-dfi-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _quietly_gone(lambda: logs.delete_log_group(logGroupName=group)))
    logs.put_index_policy(logGroupIdentifier=group, policyDocument=json.dumps({"Fields": [_FIELD]}))
    ctx.on_cleanup(lambda: _quietly_gone(lambda: logs.delete_index_policy(logGroupIdentifier=group)))

    logs.create_log_stream(logGroupName=group, logStreamName="orders")
    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName="orders",
        logEvents=[
            {"timestamp": now_ms + i, "message": json.dumps({_FIELD: f"ord-{i}", "qty": i})}
            for i in range(3)
        ],
    )

    arn_head = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:"
    own_arn = arn_head + group
    fields: list = []
    for attempt in range(20):
        fields = _indexed_fields(logs, own_arn)
        if _FIELD in fields:
            break
        # The index appears once events carrying the field have been ingested.
        time.sleep(min(2 ** attempt, 15))
    assert _FIELD in fields, f"the group's ARN reported indexed fields {fields!r}, without {_FIELD!r}"

    widest_name = (group + "-").ljust(_NAME_MAX, "z")
    missing = _refusal(
        lambda: raw.describe_field_indexes(logGroupIdentifiers=[group, arn_head + widest_name])
    )
    assert missing == ("ResourceNotFoundException", "Log group cannot be found."), (
        f"an ARN naming an absent {_NAME_MAX}-character group answered {missing!r}"
    )

    long_name = _refusal(
        lambda: raw.describe_field_indexes(logGroupIdentifiers=[group, arn_head + widest_name + "z"])
    )
    assert long_name == (
        "InvalidParameterException",
        f"Invalid LogGroup or LogStream, both must have length less than or equal to {_NAME_MAX}.",
    ), f"an ARN naming a {_NAME_MAX + 1}-character group answered {long_name!r}"

    over = (arn_head + group + "-").ljust(_IDENTIFIER_MAX + 1, "z")
    unparsed = _refusal(lambda: raw.describe_field_indexes(logGroupIdentifiers=[own_arn, over]))
    assert unparsed == ("ValidationException", "Could not parse value as a valid ARN."), (
        f"a {len(over)}-character identifier answered {unparsed!r}"
    )

    after = _indexed_fields(logs, group)
    assert _FIELD in after, f"after the refusals the group reported indexed fields {after!r}"


def _quietly_gone(delete) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
