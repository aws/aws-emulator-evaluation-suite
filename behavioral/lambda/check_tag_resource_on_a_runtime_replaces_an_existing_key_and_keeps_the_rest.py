"""tag-resource-on-a-runtime-replaces-an-existing-key-and-keeps-the-rest."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-a-runtime-replaces-an-existing-key-and-keeps-the-rest"
GROUP = "customer-managed-runtimes"
SERVICES = ["lambda"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_become(ctx, lam, arn: str, want: dict) -> dict:
    """Poll ListTags on ``arn`` every 2 s until it equals ``want``; raise with the last read."""
    left = ctx.time_left()
    stop = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 20.0)))
    while True:
        got = lam.list_tags(Resource=arn).get("Tags", {})
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"ListTags on the runtime never read {want!r}; last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource on a runtime ARN adds new keys, replaces the value of a key it already carries
    and leaves the other keys alone; UntagResource then removes only the keys it names.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/cmr-create.html
    """
    lam = ctx.client("lambda")
    core = ctx.client("lambda-core")
    name = ctx.unique_name("sim2real-rttags-").lower()

    made = core.create_runtime(Name=name, Description="tag bookkeeping",
                               Tags={"sim2real": CHECK, "team": "build"})
    ctx.on_cleanup(_teardown(
        lambda: core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=7),
        "ResourceNotFoundException"))
    arn = made["Arn"]
    _tags_become(ctx, lam, arn, {"sim2real": CHECK, "team": "build"})

    lam.tag_resource(Resource=arn, Tags={"team": "platform", "costcenter": "1234"})
    _tags_become(ctx, lam, arn, {"sim2real": CHECK, "team": "platform", "costcenter": "1234"})

    lam.untag_resource(Resource=arn, TagKeys=["costcenter"])
    _tags_become(ctx, lam, arn, {"sim2real": CHECK, "team": "platform"})

    read = core.get_runtime(RuntimeName=name)
    assert (read["Arn"], read.get("Description")) == (arn, "tag bookkeeping"), (
        f"tagging changed the runtime itself: GetRuntime read {read.get('Description')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
