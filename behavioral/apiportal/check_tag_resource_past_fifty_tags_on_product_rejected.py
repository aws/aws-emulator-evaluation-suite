"""tag-resource-past-fifty-tags-on-product-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-past-fifty-tags-on-product-rejected"
GROUP = "tagging"
SERVICES = ["apiportal"]

_LIMIT = 50


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settle(ctx, read, want: dict) -> dict:
    """Poll ``read()`` until it returns ``want``; a tag write may reach readers late."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A product holds at most 50 tags: TagResource filling it to exactly 50 succeeds, one more fresh
    key is refused and stored nothing, while re-valuing a held key at the limit is still accepted.
    """
    ap = ctx.client("apiportal")
    product = ap.create_product(
        displayName=ctx.unique_name("sim2real-taglimit-prod-"),
        description="sim2real product at its tag limit",
        apiSelectionConfiguration={"apiSelectionMode": "CUSTOM"},
        tags={"sim2real": "tag-limit"},
    )
    product_id = product["productId"]
    ctx.on_cleanup(_teardown(lambda p=product_id: ap.delete_product(productId=p),
                             "ResourceNotFoundException"))
    arn = product["productArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"products/{product_id}", arn), f"productArn has an unexpected form: {arn!r}"

    fill = {f"k{i:02d}": f"v{i:02d}" for i in range(1, _LIMIT)}
    ap.tag_resource(resourceArn=arn, tags=fill)
    full = {"sim2real": "tag-limit", **fill}
    listed = _settle(ctx, lambda: ap.list_tags_for_resource(resourceArn=arn)["tags"], full)
    assert listed == full, (
        f"after filling to {_LIMIT} tags the product lists {len(listed)} tags, expected {len(full)}"
    )

    code, msg = _refusal(lambda: ap.tag_resource(resourceArn=arn, tags={"overflow": "x"}))
    assert (code, msg) == ("BadRequestException",
                           f"The resultant tag set must not have more than {_LIMIT} user tags."), (
        f"a 51st tag key was refused with {code!r}: {msg!r}"
    )

    after = ap.list_tags_for_resource(resourceArn=arn)["tags"]
    assert after == full, (
        f"the refused TagResource changed the tags: overflow present={'overflow' in after}, "
        f"count {len(after)} (expected {len(full)})"
    )

    ap.tag_resource(resourceArn=arn, tags={"k01": "revalued"})
    revalued = {**full, "k01": "revalued"}
    shown = _settle(ctx, lambda: ap.get_product(productId=product_id).get("tags", {}), revalued)
    assert shown == revalued, (
        f"re-valuing a held key at the limit: GetProduct shows k01={shown.get('k01')!r} across "
        f"{len(shown)} tags, expected 'revalued' across {len(revalued)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
