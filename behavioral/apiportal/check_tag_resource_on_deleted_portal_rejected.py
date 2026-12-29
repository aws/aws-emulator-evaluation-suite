"""tag-resource-on-deleted-portal-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-deleted-portal-rejected"
GROUP = "tagging"
SERVICES = ["apiportal"]

_PALETTE = {
    "backgroundColor": "#F4F4F4",
    "navigationColor": "#203040",
    "headerColor": "#203040",
    "textColor": "#0A0A0A",
    "accentColor": "#2E7D32",
    "errorValidationColor": "#C62828",
}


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


def _until_refused(ctx, fn, what: str) -> tuple[str, str]:
    """Retry ``fn`` until it is refused; a delete may reach readers late."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still succeeded after the portal was deleted")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tagging a live portal succeeds and is listed; once the portal is deleted, TagResource and
    UntagResource on its ARN are refused as a bad request naming the ARN, and it lists no tags.
    """
    ap = ctx.client("apiportal")
    portal = ap.create_portal(
        portalContent={"displayName": ctx.unique_name("sim2real-tagdead-portal-"),
                       "theme": {"customColors": dict(_PALETTE)}},
        endpointConfiguration={"none": {}},
        authorization={"authorizationConfig": {"none": {}}, "fineGrainedAccessControl": "DISABLED"},
        tags={"sim2real": "tag-dead"},
    )
    portal_id = portal["portalId"]
    ctx.on_cleanup(_teardown(lambda p=portal_id: ap.delete_portal(portalId=p),
                             "ResourceNotFoundException"))
    arn = portal["portalArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:apiportal:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"portals/{portal_id}", arn), f"portalArn has an unexpected form: {arn!r}"

    ap.tag_resource(resourceArn=arn, tags={"stage": "review"})
    want = {"sim2real": "tag-dead", "stage": "review"}
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        live = ap.list_tags_for_resource(resourceArn=arn)["tags"]
        if live == want or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert live == want, f"the live portal lists tags {live!r}, expected {want!r}"

    ap.delete_portal(portalId=portal_id)
    got = _until_refused(ctx, lambda: ap.get_portal(portalId=portal_id), "GetPortal")
    assert got == ("ResourceNotFoundException", "Portal not found"), (
        f"GetPortal on the deleted portal answered {got!r}"
    )

    absent = f"The resource name (ARN) [{arn}] does not exist"
    got = _refusal(lambda: ap.tag_resource(resourceArn=arn, tags={"stage": "final"}))
    assert got == ("BadRequestException", absent), (
        f"TagResource on the deleted portal answered {got!r}"
    )
    got = _refusal(lambda: ap.untag_resource(resourceArn=arn, tagKeys=["stage"]))
    assert got == ("BadRequestException", absent), (
        f"UntagResource on the deleted portal answered {got!r}"
    )
    dead = ap.list_tags_for_resource(resourceArn=arn)["tags"]
    assert dead == {}, f"ListTagsForResource on the deleted portal still lists {dead!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
