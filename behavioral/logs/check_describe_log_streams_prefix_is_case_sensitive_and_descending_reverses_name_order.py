"""describe-log-streams-prefix-is-case-sensitive-and-descending-reverses-name-order."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-log-streams-prefix-is-case-sensitive-and-descending-reverses-name-order"
GROUP = "log-group-validation"
SERVICES = ["logs"]

_STREAMS = ("eni-0aaa1111-all", "eni-0bbb2222-all", "eni-0ccc3333-all", "vpc-0ddd4444-all")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeLogStreams logStreamNamePrefix is a case-sensitive anchored prefix (an unmatched prefix
    is an empty list, not an error) and descending=True reverses the name order, with or without it.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-fl-VpcFlowLogLogGroup-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_group(logs, group))
    for name in _STREAMS:
        logs.create_log_stream(logGroupName=group, logStreamName=name)

    every = _names(logs, logGroupName=group)
    assert every == list(_STREAMS), f"the default listing returned {every!r}, expected {list(_STREAMS)!r}"
    enis = _names(logs, logGroupName=group, logStreamNamePrefix="eni-")
    assert enis == list(_STREAMS[:3]), f"prefix 'eni-' returned {enis!r}, expected {list(_STREAMS[:3])!r}"
    upper = _names(logs, logGroupName=group, logStreamNamePrefix="ENI-")
    assert upper == [], f"the upper-cased prefix 'ENI-' matched {upper!r}; the prefix is case-sensitive"
    inner = _names(logs, logGroupName=group, logStreamNamePrefix="0aaa")
    assert inner == [], f"prefix '0aaa' matched {inner!r}; a prefix is anchored at the start of the name"

    rev = _names(logs, logGroupName=group, orderBy="LogStreamName", descending=True)
    assert rev == list(reversed(_STREAMS)), f"descending=True returned {rev!r}, expected {list(reversed(_STREAMS))!r}"
    rev_enis = _names(logs, logGroupName=group, logStreamNamePrefix="eni-", descending=True)
    assert rev_enis == list(reversed(_STREAMS[:3])), (
        f"prefix 'eni-' with descending=True returned {rev_enis!r}, expected {list(reversed(_STREAMS[:3]))!r}"
    )


def _names(logs, **kw):
    """Every stream name DescribeLogStreams returns for `kw`, all pages, in response order."""
    out = []
    for page in logs.get_paginator("describe_log_streams").paginate(**kw):
        out.extend(s["logStreamName"] for s in page["logStreams"])
    return out


def _drop_group(logs, name):
    """Delete the group; a group already gone is fine, any other failure raises."""
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
