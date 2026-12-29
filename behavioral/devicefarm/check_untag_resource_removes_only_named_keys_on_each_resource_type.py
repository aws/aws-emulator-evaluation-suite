"""untag-resource-removes-only-named-keys-on-each-resource-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-removes-only-named-keys-on-each-resource-type"
GROUP = "tagging"
SERVICES = ["devicefarm"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _assert_arn(ctx, arn: str, kind: str, tail: str) -> None:
    """The created ``kind`` arn names this Region, this account and the documented id form."""
    shape = rf"arn:aws[a-z-]*:devicefarm:{re.escape(ctx.region)}:{ctx.account}:{kind}:{tail}"
    assert re.fullmatch(shape, arn), f"the created {kind} arn has the shape {arn!r}"


def _tags_until(df, arn: str, want: dict[str, str], kind: str) -> None:
    """Poll ListTagsForResource until the tag map equals ``want``."""
    deadline, pause = time.monotonic() + 30, 1.0
    while True:
        got = {t["Key"]: t["Value"] for t in df.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if got == want:
            return
        assert time.monotonic() < deadline, f"{kind} tags are {got!r}, expected {want!r}"
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UntagResource removes exactly the named keys, ignoring a key that is absent, from a project,
    test grid project, device pool, network profile and instance profile; an upload is refused.
    Runs, sessions, devices, device instances and VPC endpoint configurations are not covered.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_UntagResource.html
    """
    df = ctx.client("devicefarm")

    project = df.create_project(name=ctx.unique_name("sim2real-untag-proj-"))["project"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_project(arn=project), "NotFoundException"))
    _assert_arn(ctx, project, "project", _UUID)
    owned = re.escape(project.rsplit(":", 1)[1]) + "/" + _UUID

    grid = df.create_test_grid_project(
        name=ctx.unique_name("sim2real-untag-grid-")
    )["testGridProject"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda: df.delete_test_grid_project(projectArn=grid), "NotFoundException"
    ))
    _assert_arn(ctx, grid, "testgrid-project", _UUID)

    pool = df.create_device_pool(
        projectArn=project,
        name=ctx.unique_name("sim2real-untag-pool-"),
        rules=[{"attribute": "PLATFORM", "operator": "EQUALS", "value": '"ANDROID"'}],
    )["devicePool"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_device_pool(arn=pool), "NotFoundException"))
    _assert_arn(ctx, pool, "devicepool", owned)

    network = df.create_network_profile(
        projectArn=project, name=ctx.unique_name("sim2real-untag-net-")
    )["networkProfile"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_network_profile(arn=network), "NotFoundException"))
    _assert_arn(ctx, network, "networkprofile", owned)

    instance = df.create_instance_profile(
        name=ctx.unique_name("sim2real-untag-inst-")
    )["instanceProfile"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda: df.delete_instance_profile(arn=instance), "NotFoundException"
    ))
    _assert_arn(ctx, instance, "instanceprofile", _UUID)

    resources = {
        "project": project,
        "test grid project": grid,
        "device pool": pool,
        "network profile": network,
        "instance profile": instance,
    }
    applied = {"sim2real": CHECK, "keep-me": "stays", "drop-me": "goes"}
    for kind, arn in resources.items():
        df.tag_resource(
            ResourceARN=arn, Tags=[{"Key": k, "Value": v} for k, v in applied.items()]
        )
        _tags_until(df, arn, applied, kind)
        df.untag_resource(ResourceARN=arn, TagKeys=["drop-me", "never-set"])
        _tags_until(df, arn, {"sim2real": CHECK, "keep-me": "stays"}, kind)

    # An upload is not among the taggable resource types.
    upload = df.create_upload(
        projectArn=project, name=ctx.unique_name("sim2real-untag-up-") + ".dat",
        type="EXTERNAL_DATA",
    )["upload"]["arn"]
    ctx.on_cleanup(_teardown(lambda: df.delete_upload(arn=upload), "NotFoundException"))
    _assert_arn(ctx, upload, "upload", owned)
    code, message = _refusal(lambda: df.untag_resource(ResourceARN=upload, TagKeys=["keep-me"]))
    assert (code, message) == (
        "ArgumentException", "A resource of type 'upload' is not taggable."
    ), (
        f"untagging an upload gave {(code, message)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
