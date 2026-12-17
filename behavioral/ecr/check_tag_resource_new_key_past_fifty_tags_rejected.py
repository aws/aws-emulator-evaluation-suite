"""tag-resource-new-key-past-fifty-tags-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-new-key-past-fifty-tags-rejected"
GROUP = "tagging"
SERVICES = ["ecr"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_until(ecr, arn: str, want: dict, budget_s: float = 30.0) -> dict:
    """Poll ListTagsForResource until it equals ``want``; return the last read either way."""
    deadline = time.monotonic() + budget_s
    while True:
        have = {t["Key"]: t["Value"] for t in ecr.list_tags_for_resource(resourceArn=arn)["tags"]}
        if have == want or time.monotonic() > deadline:
            return have
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """At 50 tags a repository refuses a new key with TooManyTagsException, yet still takes an
    overwrite of an existing key (to an empty value too); freeing one slot admits the new key.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/ecr-using-tags.html
    """
    ecr = ctx.client("ecr")
    repo = ctx.unique_name("sim2real-tagcap-").lower()
    created = ecr.create_repository(
        repositoryName=repo, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             "RepositoryNotFoundException"))
    arn = created["repositoryArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:ecr:{re.escape(ctx.region)}:{ctx.account}:repository/{re.escape(repo)}", arn
    ), f"repositoryArn {arn!r} does not name this repository"

    filler = {f"slot{i:02d}": f"value-{i:02d}" for i in range(1, 50)}
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": k, "Value": v} for k, v in filler.items()])
    full = {"sim2real": CHECK, **filler}
    have = _tags_until(ecr, arn, full)
    assert have == full, f"after filling to 50 the repository holds {len(have)} tags: {have!r}"

    code, message = _refusal(
        lambda: ecr.tag_resource(resourceArn=arn, tags=[{"Key": "extra", "Value": "x"}])
    )
    assert (code, message) == ("TooManyTagsException", "The number of tags exceeds the limit"), (
        f"a 51st tag key gave {(code, message)!r}"
    )
    have = _tags_until(ecr, arn, full)
    assert have == full, f"the refused 51st key changed the tags to {have!r}"

    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "slot07", "Value": "rewritten"},
                                            {"Key": "slot08", "Value": ""}])
    overwritten = {**full, "slot07": "rewritten", "slot08": ""}
    have = _tags_until(ecr, arn, overwritten)
    assert have == overwritten, (
        f"overwriting two keys at the cap left {len(have)} tags, slot07={have.get('slot07')!r}, "
        f"slot08={have.get('slot08')!r}"
    )

    ecr.untag_resource(resourceArn=arn, tagKeys=["slot01"])
    ecr.tag_resource(resourceArn=arn, tags=[{"Key": "extra", "Value": "x"}])
    final = {k: v for k, v in overwritten.items() if k != "slot01"}
    final["extra"] = "x"
    have = _tags_until(ecr, arn, final)
    assert have == final, f"after freeing a slot the new key gave {len(have)} tags: {have!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
