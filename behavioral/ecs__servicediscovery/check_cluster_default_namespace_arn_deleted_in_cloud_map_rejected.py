"""cluster-default-namespace-arn-deleted-in-cloud-map-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-default-namespace-arn-deleted-in-cloud-map-rejected"
GROUP = "service-connect-defaults"
SERVICES = ["ecs", "servicediscovery"]

_SD_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_ECS_TAGS = [{"key": "sim2real", "value": CHECK}]


def _until(read, done, what: str, budget_s: float = 180.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises, quoting the answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _op_done(sd, op_id: str, what: str) -> dict:
    op = _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        what,
    )
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"{what} ended {op['Status']}: {op.get('ErrorMessage')!r}")
    return op


def _new_namespace(ctx, sd, label: str) -> tuple[str, str]:
    """Create an HTTP namespace, register its delete, and return ``(id, arn)``."""
    name = ctx.unique_name(f"sim2real-xsvc-scgone-{label}-")
    op_id = sd.create_http_namespace(Name=name, Tags=_SD_TAGS)["OperationId"]
    ns_id = _op_done(sd, op_id, f"creation of namespace {name}")["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda i=ns_id: _delete_namespace(sd, i))
    return ns_id, sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]


def _delete_namespace(sd, ns_id: str) -> None:
    try:
        op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NamespaceNotFound":
            return
        raise
    _op_done(sd, op_id, f"deletion of namespace {ns_id}")


def _delete_cluster(ecs, name: str) -> None:
    """Delete the cluster, retrying while its Service Connect attachment settles, and read it INACTIVE."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code != "UpdateInProgressException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    _until(
        lambda: ecs.describe_clusters(clusters=[name])["clusters"],
        lambda found: all(c["status"] == "INACTIVE" for c in found),
        f"cluster {name} to read INACTIVE",
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a default namespace ARN whose Cloud Map namespace was deleted, and no
    cluster of that name exists; the same request naming a live namespace's ARN is accepted.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_CreateCluster.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ClusterServiceConnectDefaultsRequest.html
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    _, live_arn = _new_namespace(ctx, sd, "live")
    gone_id, gone_arn = _new_namespace(ctx, sd, "gone")

    control = ctx.unique_name("sim2real-xsvc-scgone-ok-")
    made = ecs.create_cluster(
        clusterName=control, serviceConnectDefaults={"namespace": live_arn}, tags=_ECS_TAGS
    )["cluster"]
    ctx.on_cleanup(lambda c=control: _delete_cluster(ecs, c))
    assert made["serviceConnectDefaults"]["namespace"] == live_arn, (
        f"the control cluster names {made['serviceConnectDefaults']!r}, not the live namespace"
    )

    _delete_namespace(sd, gone_id)
    lookup = _refusal(lambda: sd.get_namespace(Id=gone_id))
    assert lookup == ("NamespaceNotFound", ""), f"Cloud Map read the deleted namespace with {lookup!r}"

    refused = ctx.unique_name("sim2real-xsvc-scgone-no-")
    # Registered before the call: a target that wrongly accepts it must not leak the cluster.
    ctx.on_cleanup(lambda c=refused: _delete_cluster(ecs, c))
    code, message = _refusal(lambda: ecs.create_cluster(
        clusterName=refused, serviceConnectDefaults={"namespace": gone_arn}, tags=_ECS_TAGS
    ))
    assert code == "NamespaceNotFoundException", (
        f"CreateCluster with a deleted namespace's ARN answered {code!r}: {message!r}"
    )

    found = ecs.describe_clusters(clusters=[refused])
    assert [c["status"] for c in found["clusters"] if c["status"] != "INACTIVE"] == [], (
        f"the refused request left a cluster behind: {found['clusters']!r}"
    )
    assert [f["reason"] for f in found["failures"]] == ["MISSING"], (
        f"DescribeClusters reports {found['failures']!r} for the refused cluster name"
    )
    settled = _until(
        lambda: ecs.describe_clusters(clusters=[control])["clusters"][0],
        lambda c: c["status"] == "ACTIVE",
        f"control cluster {control} to be ACTIVE",
    )
    assert settled["serviceConnectDefaults"]["namespace"] == live_arn, (
        f"the control cluster reads {settled['serviceConnectDefaults']!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
