"""tag-resource-aws-prefixed-key-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-aws-prefixed-key-rejected"
GROUP = "tagging"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "reserved-prefix"}
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, status) of the error ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a tag key that starts with the reserved 'aws:' prefix and stores
    nothing from that request, while a key merely containing 'aws' is accepted.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_TagResource.html
    """
    ac = ctx.client("appconfig")

    created = ac.create_application(Name=ctx.unique_name("sim2real-rpk-app-"), Tags=_TAGS)
    app_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id or ""), f"CreateApplication returned a malformed Id {app_id!r}"
    arn = f"arn:aws:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"

    ac.tag_resource(ResourceArn=arn, Tags={"team-aws:owner": "platform"})
    control = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert control == {**_TAGS, "team-aws:owner": "platform"}, (
        f"a key containing 'aws:' past its first character was not stored: {control!r}")

    got = _refusal(lambda: ac.tag_resource(
        ResourceArn=arn, Tags={"aws:owner": "platform", "kept-out": "yes"}))
    assert got == ("BadRequestException", "Internal error", 400), (
        f"a key starting 'aws:' gave {got!r}")

    after = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert after == control, (
        f"the refused TagResource stored tags anyway: {sorted(set(after) - set(control))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
