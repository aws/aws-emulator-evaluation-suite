"""tag-resource-on-deleted-app-bundle-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-deleted-app-bundle-rejected"
GROUP = "lifecycle"
SERVICES = ["appfabric"]

# AppFabric is served only in us-east-1, eu-west-1 and ap-northeast-1; the bundle lives in one.
_APPFABRIC_REGION = "us-east-1"


def _refusal(call):
    """The (code, message) the call is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes: str):
    """A cleanup running undo() that returns only when AWS answers one of gone_codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _bundle_arns(af) -> list[str]:
    arns: list[str] = []
    kwargs: dict = {"maxResults": 50}
    while True:
        page = af.list_app_bundles(**kwargs)
        arns.extend(s["arn"] for s in page.get("appBundleSummaryList", []))
        if not page.get("nextToken"):
            return arns
        kwargs["nextToken"] = page["nextToken"]


def _clear_stale_bundle(af) -> None:
    """An account holds at most one app bundle, so delete an empty one left by an earlier run."""
    for arn in _bundle_arns(af):
        owned = af.list_tags_for_resource(resourceArn=arn)["tags"]
        if any(t["key"] == "sim2real" for t in owned):
            af.delete_app_bundle(appBundleIdentifier=arn)


def _tag_map(af, arn: str) -> dict:
    return {t["key"]: t["value"] for t in af.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:appfabric-app-bundle")
def run(ctx) -> None:
    """Once an app bundle is deleted, tagging, untagging and listing tags on its ARN are refused
    as not found, though the same TagResource and UntagResource worked while it existed.
    """
    af = ctx.client("appfabric", region=_APPFABRIC_REGION)
    _clear_stale_bundle(af)

    bundle_arn = af.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "sim2real", "value": CHECK}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(
        _teardown(
            lambda arn=bundle_arn: af.delete_app_bundle(appBundleIdentifier=arn),
            "ResourceNotFoundException",
        )
    )
    arn_pattern = (
        rf"arn:aws[a-z-]*:appfabric:{_APPFABRIC_REGION}:{re.escape(ctx.account)}"
        r":appbundle/[0-9a-f-]+"
    )
    assert re.fullmatch(arn_pattern, bundle_arn), (
        f"CreateAppBundle returned an ARN not shaped like an app bundle ARN: {bundle_arn!r}"
    )

    # Positive control: on the live bundle the same tag and untag calls take effect.
    af.tag_resource(resourceArn=bundle_arn, tags=[{"key": "stage", "value": "live"}])
    live = _tag_map(af, bundle_arn)
    assert live == {"sim2real": CHECK, "stage": "live"}, f"live bundle tags were {live!r}"
    af.untag_resource(resourceArn=bundle_arn, tagKeys=["stage"])
    trimmed = _tag_map(af, bundle_arn)
    assert trimmed == {"sim2real": CHECK}, f"tags after untag were {trimmed!r}"

    af.delete_app_bundle(appBundleIdentifier=bundle_arn)

    gone = _refusal(lambda: af.get_app_bundle(appBundleIdentifier=bundle_arn))
    assert gone == ("ResourceNotFoundException", "The app bundle ID was not found."), (
        f"GetAppBundle on the deleted bundle answered {gone!r}"
    )

    tagged = _refusal(
        lambda: af.tag_resource(resourceArn=bundle_arn, tags=[{"key": "stage", "value": "dead"}])
    )
    assert tagged == ("ResourceNotFoundException", "The app bundle ID was not found."), (
        f"TagResource on the deleted bundle answered {tagged!r}"
    )

    untagged = _refusal(lambda: af.untag_resource(resourceArn=bundle_arn, tagKeys=["sim2real"]))
    assert untagged == ("ResourceNotFoundException", "The app bundle ID was not found."), (
        f"UntagResource on the deleted bundle answered {untagged!r}"
    )

    listed = _refusal(lambda: af.list_tags_for_resource(resourceArn=bundle_arn))
    assert listed == ("ResourceNotFoundException", "The app bundle ID was not found."), (
        f"ListTagsForResource on the deleted bundle answered {listed!r}"
    )

    # The refused TagResource must not have revived the bundle in the account's listing.
    assert bundle_arn not in _bundle_arns(af), "the deleted bundle is listed again"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
