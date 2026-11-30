"""runtime-delivery-source-unsupported-log-type-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-delivery-source-unsupported-log-type-rejected"
GROUP = "environment-fidelity"
SERVICES = ['bedrock-agentcore-control', 'logs']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutDeliverySource for an AgentCore runtime ARN with a logType the service does not vend is
    rejected with exactly ValidationException and creates nothing; APPLICATION_LOGS for the same ARN
    is accepted as the control, so the log type is the only thing validated here.
    """
    logs = ctx.client("logs")
    tok = ctx.unique_name("sim2real-agentmcp-src-")
    arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/sim2real_{uuid.uuid4().hex[:10]}-AAAAAAAAAA"
    bad, good = f"{tok}-bad", f"{tok}-good"
    ctx.on_cleanup(lambda: _drop_source(logs, bad))
    code, message = _error(lambda: logs.put_delivery_source(
        name=bad, resourceArn=arn, logType="ERROR_LOGS", tags={"sim2real": CHECK}))
    expected = ("ValidationException", "This service is not allowed for this LogSource.")
    assert (code, message) == expected, f"unsupported logType returned {(code, message)!r}"

    code2, message2 = _error(lambda: logs.get_delivery_source(name=bad))
    expected2 = ("ResourceNotFoundException", "Requested Delivery Source does not exist in this account.")
    assert (code2, message2) == expected2, f"the refused source exists anyway: {(code2, message2)!r}"

    ctx.on_cleanup(lambda: _drop_source(logs, good))
    src = logs.put_delivery_source(
        name=good, resourceArn=arn, logType="APPLICATION_LOGS", tags={"sim2real": CHECK})["deliverySource"]
    assert (src["logType"], src["resourceArns"]) == ("APPLICATION_LOGS", [arn]), f"control source {src!r}"


def _error(fn):
    """The (code, message) of the ClientError fn() raises; an unexpected SUCCESS fails loudly."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be rejected, it succeeded: {result!r}")


def _drop_source(logs, name):
    try:
        logs.delete_delivery_source(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
