"""start-live-tail-delivery-class-log-group-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-live-tail-delivery-class-log-group-rejected"
GROUP = "live-tail"
SERVICES = ["logs"]


def _drop_group(logs, name):
    def undo() -> None:
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    stream = result.get("responseStream")
    if stream is not None:
        stream.close()
    raise AssertionError(f"the call was expected to be refused but it succeeded: {result!r}")


def _described(logs, name) -> dict:
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for group in page["logGroups"]:
            if group["logGroupName"] == name:
                return group
    raise AssertionError(f"log group {name!r} is not listed by DescribeLogGroups")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Live Tail session can be opened only on a Standard class log group: a DELIVERY class
    group is refused with InvalidParameterException, while a Standard group opens a session
    whose start event names it.
    """
    logs = ctx.client("logs")
    standard = ctx.unique_name("sim2real-behav-tailstd-")
    delivery = ctx.unique_name("sim2real-behav-taildlv-")
    logs.create_log_group(logGroupName=standard, tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, standard))
    logs.create_log_group(logGroupName=delivery, logGroupClass="DELIVERY", tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop_group(logs, delivery))

    std_desc = _described(logs, standard)
    dlv_desc = _described(logs, delivery)
    assert std_desc.get("logGroupClass") == "STANDARD", f"standard group read back {std_desc!r}"
    assert dlv_desc.get("logGroupClass") == "DELIVERY", f"delivery group read back {dlv_desc!r}"
    std_arn, dlv_arn = std_desc["logGroupArn"], dlv_desc["logGroupArn"]

    session = logs.start_live_tail(logGroupIdentifiers=[std_arn])["responseStream"]
    try:
        first = next(iter(session))
    finally:
        session.close()
    start = first.get("sessionStart")
    assert start is not None, f"the first stream event was {sorted(first)!r}, not sessionStart"
    assert start.get("logGroupIdentifiers") == [std_arn], (
        f"sessionStart named {start.get('logGroupIdentifiers')!r}, expected only the Standard group"
    )

    got = _refusal(lambda: logs.start_live_tail(logGroupIdentifiers=[dlv_arn]))
    assert got == ("InvalidParameterException", "This operation is only supported on the Standard log class."), (
        f"Live Tail on a DELIVERY class group answered {got!r}"
    )

    mixed = _refusal(lambda: logs.start_live_tail(logGroupIdentifiers=[std_arn, dlv_arn]))
    assert mixed == ("InvalidParameterException", "This operation is only supported on the Standard log class."), (
        f"Live Tail naming a Standard and a DELIVERY group answered {mixed!r}"
    )

    assert _described(logs, delivery).get("logGroupClass") == "DELIVERY", (
        "the refused session changed the DELIVERY group's class"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
