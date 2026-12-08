"""list-tasks-page-size-outside-one-to-hundred-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tasks-page-size-outside-one-to-hundred-rejected"
GROUP = "pagination"
SERVICES = ["ecs"]

# The refusal message for each out-of-range page size.
_EXPECTED = {0: "Max results can not be lesser than 1", 101: "Max results can not be greater than 100"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _first_listing(ctx, ecs, cluster: str) -> dict:
    """ListTasks with maxResults 1, polled while a just-created cluster is not yet visible."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60.0))
    while True:
        try:
            return ecs.list_tasks(cluster=cluster, maxResults=1)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the created cluster never became listable") from exc
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTasks accepts maxResults 1 and 100 on a cluster and refuses 0 and 101
    with InvalidParameterException, so a page size is held to its documented range.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html
    """
    ecs = ctx.client("ecs")
    cluster = ctx.unique_name("sim2real-ltps-")
    made = ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))
    assert made["cluster"]["clusterName"] == cluster, (
        f"CreateCluster named the cluster {made['cluster']['clusterName']!r}"
    )

    for size in (1, 100):
        page = (_first_listing(ctx, ecs, cluster) if size == 1
                else ecs.list_tasks(cluster=cluster, maxResults=size))
        assert page["taskArns"] == [], (
            f"maxResults={size} on a cluster with no task listed {len(page['taskArns'])} task(s)"
        )
        assert "nextToken" not in page, f"maxResults={size} on an empty cluster returned a token"

    for size, message in _EXPECTED.items():
        got = _refusal(lambda s=size: ecs.list_tasks(cluster=cluster, maxResults=s))
        assert got == ("InvalidParameterException", message), (
            f"maxResults={size}: expected InvalidParameterException {message!r}, got {got!r}"
        )

    again = ecs.list_tasks(cluster=cluster, maxResults=100)
    assert again["taskArns"] == [] and "nextToken" not in again, (
        f"maxResults=100 after the refusals listed {len(again['taskArns'])} task(s), "
        f"token present: {'nextToken' in again}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
