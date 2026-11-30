"""escc-describe-services-on-an-unknown-cluster-is-cluster-not-found."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "escc-describe-services-on-an-unknown-cluster-is-cluster-not-found"
GROUP = "rejection"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeServices rejects a cluster name AWS never issued with ClusterNotFoundException, but
    a cluster this check deleted (still readable as INACTIVE) is a known cluster: the call answers
    normally with a MISSING failure, not the exception a never-issued name draws.
    """
    ecs = ctx.client("ecs")

    ghost = ctx.unique_name("sim2real-scn-escc-nocl-")
    got = _error(lambda: ecs.describe_services(cluster=ghost, services=["anything"]))
    assert got == ("ClusterNotFoundException", "Cluster not found."), f"never-issued cluster: {got!r}"

    name = ctx.unique_name("sim2real-scn-escc-cl-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _best_effort(lambda: ecs.delete_cluster(cluster=name)))
    ecs.delete_cluster(cluster=name)
    described = ecs.describe_clusters(clusters=[name])["clusters"]
    assert described and described[0]["status"] == "INACTIVE", (
        f"the deleted cluster must still read back INACTIVE; got {described!r}"
    )

    resp = ecs.describe_services(cluster=name, services=["anything"])
    assert resp.get("services") == [], (
        f"an INACTIVE cluster is a known cluster; DescribeServices must not raise, got "
        f"services {resp.get('services')!r}"
    )
    reasons = [f.get("reason") for f in resp.get("failures") or []]
    assert reasons == ["MISSING"], (
        f"the never-created service on the INACTIVE cluster must read as MISSING; got {reasons!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it")


def _best_effort(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
