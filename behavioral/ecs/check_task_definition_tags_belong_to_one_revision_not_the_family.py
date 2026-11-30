"""task-definition-tags-belong-to-one-revision-not-the-family."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "task-definition-tags-belong-to-one-revision-not-the-family"
GROUP = "reference-identity"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/docker/library/nginx:1.27"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags attach to one task definition revision: two revisions of a family keep their own
    registration tags, a bare-family describe returns the newest revision's tags, and tagging
    revision 1 later leaves revision 2 untouched.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecstdtag-")
    rev1 = _register(ctx, ecs, family, "blue")
    rev2 = _register(ctx, ecs, family, "green")

    def tags_of(arn: str) -> dict:
        return {t["key"]: t["value"] for t in ecs.list_tags_for_resource(resourceArn=arn)["tags"]}

    base = {"sim2real": "ecs-td-tags"}
    assert tags_of(rev1) == {**base, "team": "blue"}, f"revision 1 tags: {tags_of(rev1)!r}"
    assert tags_of(rev2) == {**base, "team": "green"}, f"revision 2 tags: {tags_of(rev2)!r}"
    latest = ecs.describe_task_definition(taskDefinition=family, include=["TAGS"])
    got = (latest["taskDefinition"]["taskDefinitionArn"],
           {t["key"]: t["value"] for t in latest["tags"]})
    assert got == (rev2, {**base, "team": "green"}), (
        f"a bare-family describe must carry revision 2's tags, got {got!r}")

    ecs.tag_resource(resourceArn=rev1, tags=[{"key": "stage", "value": "retired"}])
    assert tags_of(rev1) == {**base, "team": "blue", "stage": "retired"}, (
        f"revision 1 after TagResource: {tags_of(rev1)!r}")
    assert tags_of(rev2) == {**base, "team": "green"}, (
        f"tagging revision 1 must leave revision 2 alone, got {tags_of(rev2)!r}")


def _register(ctx, ecs, family: str, team: str) -> str:
    """An EC2 bridge revision tagged at registration; retired and deleted on cleanup."""
    arn = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128, "essential": True}],
        tags=[{"key": "sim2real", "value": "ecs-td-tags"}, {"key": "team", "value": team}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
