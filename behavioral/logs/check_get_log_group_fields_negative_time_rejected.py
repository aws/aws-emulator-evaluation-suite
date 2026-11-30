"""get-log-group-fields-negative-time-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-log-group-fields-negative-time-rejected"
GROUP = "query"
SERVICES = ["logs"]


def _code_and_message(call):
    """Code and message of the refusal ``call`` raises; a success is a failure of the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"GetLogGroupFields was expected to fail, it returned {result!r}")


def _field_names(logs, group, at_s):
    return {f["name"] for f in logs.get_log_group_fields(logGroupName=group, time=at_s)["logGroupFields"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetLogGroupFields refuses a time of -1 s, while time 0, the epoch itself, is accepted and a
    time at the written events reports their JSON key as a discovered field.
    """
    logs = ctx.client("logs")
    # The SDK rejects -1 before sending; the unvalidated client lets the service rule on it.
    plain = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))
    group = ctx.unique_name("sim2real-glgftime-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    logs.create_log_stream(logGroupName=group, logStreamName="fields")

    now_ms = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group, logStreamName="fields",
        logEvents=[{"timestamp": now_ms + i, "message": json.dumps({"orderStage": f"s{i}"})}
                   for i in range(4)],
    )
    centre_s = now_ms // 1000

    # Field discovery for new events is asynchronous; poll until the written key is reported.
    deadline = time.monotonic() + 150
    while True:
        current = _field_names(plain, group, centre_s)
        if "orderStage" in current or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert "orderStage" in current, f"time={centre_s} never reported orderStage; fields were {sorted(current)!r}"

    at_epoch = plain.get_log_group_fields(logGroupName=group, time=0)["logGroupFields"]
    malformed = [f for f in at_epoch if set(f) != {"name", "percent"}]
    assert not malformed, f"time=0 was accepted but returned malformed fields {malformed!r}"

    refused = _code_and_message(lambda: plain.get_log_group_fields(logGroupName=group, time=-1))
    assert refused == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'time' failed to satisfy constraint: "
        "Member must have value greater than or equal to 0",
    ), f"time=-1 was answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
