"""ecsdeploy-cluster-recreate-with-conflicting-settings-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-cluster-recreate-with-conflicting-settings-rejected"
GROUP = "negative-boundary"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster on an existing name is idempotent on identical arguments and refuses
    conflicting ones, with the exact message, leaving the original setting in place."""
    ecs = ctx.client("ecs")
    name = _cluster(ctx, ecs, insights=True)
    arn = ecs.describe_clusters(clusters=[name])["clusters"][0]["clusterArn"]
    tags_ = [{"key": "sim2real", "value": "ecsdeploy"}]
    again = ecs.create_cluster(clusterName=name, tags=tags_,
                               settings=[{"name": "containerInsights", "value": "enabled"}])["cluster"]
    assert again["clusterArn"] == arn, f"an identical re-create returns {again['clusterArn']!r}, not {arn!r}"
    got = _error(lambda: ecs.create_cluster(
        clusterName=name, tags=tags_, settings=[{"name": "containerInsights", "value": "disabled"}]))
    expected = ("InvalidParameterException",
                "Arguments on this idempotent request are inconsistent with arguments used "
                "in previous request(s).")
    assert got == expected, (
        f"re-creating {name!r} with conflicting settings must be refused with {expected!r}; got {got!r}")
    setting = ecs.describe_clusters(clusters=[name], include=["SETTINGS"])["clusters"][0]["settings"]
    assert setting == [{"name": "containerInsights", "value": "enabled"}], (
        f"the refused call must not flip the setting; got {setting!r}")


def _error(fn) -> tuple[str, str]:
    """Call fn(); return its botocore (code, message). RAISES when the call succeeds: real AWS rejects it."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call SUCCEEDED with {result!r}; real AWS rejects it")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises.

    Only the resource's own not_found codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cluster(ctx, ecs, *, insights: bool = True) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-cl-")
    kw = {"settings": [{"name": "containerInsights", "value": "enabled"}]} if insights else {}
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": "ecsdeploy"}], **kw)
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
