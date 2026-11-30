"""cluster-insights-enhanced-round-trips-and-settings-need-include."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-insights-enhanced-round-trips-and-settings-need-include"
GROUP = "config-round-trip"
SERVICES = ["ecs"]

_TAGS = [{"key": "sim2real", "value": "ecs-insights"}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Explicit containerInsights values (enhanced, disabled) read back per cluster only under
    include=SETTINGS, settings stay withheld as [] without it, and raising one cluster to a third
    distinct value leaves the other cluster's own setting unchanged.
    """
    ecs = ctx.client("ecs")
    tok = ctx.unique_name("sim2real-ecsins-")
    enhanced = _cluster(ctx, ecs, f"{tok}-enh", "enhanced")
    plain = _cluster(ctx, ecs, f"{tok}-dis", "disabled")

    def settings(*include: str) -> dict:
        kw = {"include": list(include)} if include else {}
        return {c["clusterName"]: c["settings"]
                for c in ecs.describe_clusters(clusters=[enhanced, plain], **kw)["clusters"]}

    want = {enhanced: [{"name": "containerInsights", "value": "enhanced"}],
            plain: [{"name": "containerInsights", "value": "disabled"}]}
    assert settings("SETTINGS") == want, (
        f"include=SETTINGS must read the declared values, got {settings('SETTINGS')!r}")
    assert settings() == {enhanced: [], plain: []}, (
        f"without include=SETTINGS the settings are withheld as [], got {settings()!r}")

    ecs.update_cluster_settings(cluster=plain,
                                settings=[{"name": "containerInsights", "value": "enabled"}])
    raised = {enhanced: want[enhanced],
              plain: [{"name": "containerInsights", "value": "enabled"}]}
    _poll(lambda: settings("SETTINGS"), lambda s: s == raised,
          f"{plain!r} reading containerInsights=enabled while {enhanced!r} stays unchanged")
    assert settings() == {enhanced: [], plain: []}, (
        f"the update must not make settings appear without include, got {settings()!r}")


def _poll(probe, predicate, description: str, *, timeout_s=120.0, interval_s=3.0):
    """Poll probe() until predicate(result) holds; raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _cluster(ctx, ecs, name: str, insights: str) -> str:
    """A cluster with an explicit containerInsights value, so no account default is read."""
    ecs.create_cluster(clusterName=name, tags=_TAGS,
                       settings=[{"name": "containerInsights", "value": insights}])

    def _drop() -> None:
        try:
            ecs.delete_cluster(cluster=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
