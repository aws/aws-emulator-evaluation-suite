"""modify-event-subscription-lists-a-cluster-source-id-no-cluster-holds."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-event-subscription-lists-a-cluster-source-id-no-cluster-holds"
GROUP = "event-subscription"
SERVICES = ["redshift"]

_MARK = [{"Key": "purpose", "Value": CHECK}]


def _drop(delete, gone: str):
    def drop() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise
    return drop


def _view(rs, name: str) -> tuple:
    """(source type, sorted source ids, status, enabled) of the named subscription."""
    subs = rs.describe_event_subscriptions(SubscriptionName=name)["EventSubscriptionsList"]
    assert len(subs) == 1, f"reading the subscription by name returned {len(subs)} entries"
    sub = subs[0]
    return (sub["SourceType"], sorted(sub.get("SourceIdsList", [])), sub["Status"], sub["Enabled"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyEventSubscription does not look sources up: a cluster source id that names no cluster
    is accepted and listed on the active subscription, and a later modify to a parameter group
    replaces both the source type and the id list.
    """
    rs = ctx.client("redshift")
    sns = ctx.client("sns")

    topic = sns.create_topic(Name=ctx.unique_name(), Tags=_MARK)["TopicArn"]
    ctx.on_cleanup(_drop(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    group = ctx.unique_name()
    rs.create_cluster_parameter_group(
        ParameterGroupName=group,
        ParameterGroupFamily="redshift-2.0",
        Description="subscription source",
        Tags=_MARK,
    )
    ctx.on_cleanup(_drop(
        lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group),
        "ClusterParameterGroupNotFound",
    ))

    name = ctx.unique_name()
    rs.create_event_subscription(
        SubscriptionName=name, SnsTopicArn=topic, SourceType="cluster", Severity="INFO", Tags=_MARK
    )
    ctx.on_cleanup(_drop(lambda: rs.delete_event_subscription(SubscriptionName=name), "SubscriptionNotFound"))
    assert _view(rs, name) == ("cluster", [], "active", True), (
        f"the new subscription reads back {_view(rs, name)!r}"
    )

    nowhere = ctx.unique_name("no-cluster-")
    echoed = rs.modify_event_subscription(SubscriptionName=name, SourceType="cluster", SourceIds=[nowhere])
    assert echoed["EventSubscription"].get("SourceIdsList") == [nowhere], (
        "the modify naming a cluster id did not echo that id as the subscription's only source"
    )
    listed = _view(rs, name)
    assert listed == ("cluster", [nowhere], "active", True), (
        f"after naming a cluster id no cluster holds the subscription reads "
        f"(type {listed[0]!r}, {len(listed[1])} id(s), ids match: {listed[1] == [nowhere]}, "
        f"{listed[2]!r}, {listed[3]!r})"
    )

    rs.modify_event_subscription(
        SubscriptionName=name, SourceType="cluster-parameter-group", SourceIds=[group]
    )
    moved = _view(rs, name)
    assert moved == ("cluster-parameter-group", [group], "active", True), (
        f"after moving to the parameter group the subscription reads {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
