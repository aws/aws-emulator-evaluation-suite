"""update-cluster-settings-miscased-insights-value-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-cluster-settings-miscased-insights-value-rejected"
GROUP = "validation"
SERVICES = ["ecs"]


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` raises; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _insights(ecs, cluster: str, want: list) -> list:
    """The containerInsights values DescribeClusters reports, read until they equal ``want``."""
    deadline = time.monotonic() + 30.0
    while True:
        found = ecs.describe_clusters(clusters=[cluster], include=["SETTINGS"])["clusters"]
        assert len(found) == 1, f"DescribeClusters returned {len(found)} clusters for one name"
        got = [s["value"] for s in found[0].get("settings", []) if s["name"] == "containerInsights"]
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateClusterSettings takes containerInsights values case-sensitively: a capitalised
    value is refused and the cluster keeps the value it had, while the lower-case one applies.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-ecs-insights-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}],
                       settings=[{"name": "containerInsights", "value": "disabled"}])
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=name))
    seen = _insights(ecs, name, ["disabled"])
    assert seen == ["disabled"], f"the new cluster reads insights {seen!r}"

    applied = ecs.update_cluster_settings(
        cluster=name, settings=[{"name": "containerInsights", "value": "enhanced"}])["cluster"]
    echoed = [s["value"] for s in applied["settings"] if s["name"] == "containerInsights"]
    assert echoed == ["enhanced"], f"UpdateClusterSettings echoed insights {echoed!r}"
    seen = _insights(ecs, name, ["enhanced"])
    assert seen == ["enhanced"], f"after the accepted update DescribeClusters reads {seen!r}"

    got = _refusal(lambda: ecs.update_cluster_settings(
        cluster=name, settings=[{"name": "containerInsights", "value": "Disabled"}]))
    assert got == ("InvalidParameterException", "Invalid setting 'value'"), (
        f"the capitalised value was refused with {got!r}")

    seen = _insights(ecs, name, ["enhanced"])
    assert seen == ["enhanced"], f"after the refused update DescribeClusters reads {seen!r}"

    restored = ecs.update_cluster_settings(
        cluster=name, settings=[{"name": "containerInsights", "value": "disabled"}])["cluster"]
    echoed = [s["value"] for s in restored["settings"] if s["name"] == "containerInsights"]
    assert echoed == ["disabled"], f"the lower-case value was answered with {echoed!r}"
    seen = _insights(ecs, name, ["disabled"])
    assert seen == ["disabled"], f"after the lower-case update DescribeClusters reads {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
