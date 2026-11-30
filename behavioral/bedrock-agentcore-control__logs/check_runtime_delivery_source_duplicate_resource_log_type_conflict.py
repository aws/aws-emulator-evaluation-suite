"""runtime-delivery-source-duplicate-resource-log-type-conflict."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-delivery-source-duplicate-resource-log-type-conflict"
GROUP = "environment-fidelity"
SERVICES = ['bedrock-agentcore-control', 'logs']


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second delivery source under a new name for the same resourceArn and APPLICATION_LOGS is
    rejected with exactly ConflictException and is not created, while USAGE_LOGS for the same ARN is
    accepted and the first source is unchanged.
    """
    logs = ctx.client("logs")
    tok = ctx.unique_name("sim2real-agentmcp-src-")
    arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/sim2real_{uuid.uuid4().hex[:10]}-AAAAAAAAAA"
    first, second, usage = f"{tok}-a", f"{tok}-b", f"{tok}-u"
    for n in (first, second, usage):
        ctx.on_cleanup(lambda n=n: _drop_source(logs, n))
    one = logs.put_delivery_source(
        name=first, resourceArn=arn, logType="APPLICATION_LOGS", tags={"sim2real": CHECK})["deliverySource"]

    code, message = _error(lambda: logs.put_delivery_source(
        name=second, resourceArn=arn, logType="APPLICATION_LOGS", tags={"sim2real": CHECK}))
    expected = "This ResourceId has already been used in another Delivery Source in this account."
    assert (code, message) == ("ConflictException", expected), \
        f"second APPLICATION_LOGS source for one ARN returned {(code, message)!r}"

    code2, message2 = _error(lambda: logs.get_delivery_source(name=second))
    expected2 = "Requested Delivery Source does not exist in this account."
    assert (code2, message2) == ("ResourceNotFoundException", expected2), \
        f"the refused source exists anyway: {(code2, message2)!r}"

    u = logs.put_delivery_source(
        name=usage, resourceArn=arn, logType="USAGE_LOGS", tags={"sim2real": CHECK})["deliverySource"]
    assert u["logType"] == "USAGE_LOGS", f"control USAGE_LOGS source {u!r}"
    assert logs.get_delivery_source(name=first)["deliverySource"] == one, "the first source changed"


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
