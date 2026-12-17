"""tag-resource-past-fifty-tags-on-one-application-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-past-fifty-tags-on-one-application-rejected"
GROUP = "tagging"
SERVICES = ["appconfig"]

_LIMIT = 50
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
    """A TagResource that would take a resource past 50 tags is refused with BadRequestException
    and changes nothing.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_TagResource.html
    """
    ac = ctx.client("appconfig")

    start = {"sim2real": "tag-ceiling"}
    start.update({f"held-{i:02d}": f"v{i}" for i in range(1, _LIMIT - 1)})
    assert len(start) == _LIMIT - 1, f"built {len(start)} starting tags, not {_LIMIT - 1}"
    created = ac.create_application(Name=ctx.unique_name("sim2real-tcl-app-"), Tags=start)
    app_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(app_id or ""), f"CreateApplication returned a malformed Id {app_id!r}"
    arn = f"arn:aws:appconfig:{ctx.region}:{ctx.account}:application/{app_id}"

    held = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert held == start, f"the new application holds {len(held)} tags, not the {len(start)} sent"

    ac.tag_resource(ResourceArn=arn, Tags={"fill": "fiftieth"})
    full = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert len(full) == _LIMIT and full.get("fill") == "fiftieth", (
        f"after the 50th tag the application holds {len(full)} tags, fill={full.get('fill')!r}")

    got = _refusal(lambda: ac.tag_resource(ResourceArn=arn, Tags={"over": "fifty-first"}))
    ceiling = f"The resultant tag set must not have more than {_LIMIT} user tags."
    assert got == ("BadRequestException", ceiling, 400), (
        f"a 51st tag key gave {got!r}")

    after = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert after == full, (
        f"the refused TagResource changed the tags: now {len(after)}, over={after.get('over')!r}")

    ac.tag_resource(ResourceArn=arn, Tags={"fill": "re-valued"})
    revalued = ac.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert len(revalued) == _LIMIT and revalued.get("fill") == "re-valued", (
        f"re-valuing a held key at the limit gave {len(revalued)} tags, fill={revalued.get('fill')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
