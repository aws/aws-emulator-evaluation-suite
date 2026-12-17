"""untag-reserved-aws-prefix-key-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'untag-reserved-aws-prefix-key-rejected'
GROUP = 'tagging'
SERVICES = ['resource-groups']


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected Untag to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untag naming a key in the reserved aws: prefix is refused with BadRequestException and
    removes nothing; without it the same request removes its key and ignores one never set.

    Reference: https://docs.aws.amazon.com/ARG/latest/APIReference/API_Tag.html
    """
    rg = ctx.client("resource-groups")
    name = ctx.unique_name("sim2real-rg-untagaws-")
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": f"{name}-members", "Values": ["none"]}],
        }),
    }
    start_tags = {"sim2real": CHECK, "keeper": "stays", "goner": "leaves"}
    created = rg.create_group(Name=name, ResourceQuery=query, Tags=start_tags)
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=name), "NotFoundException"))
    arn = created["Group"]["GroupArn"]
    shape = (
        rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":group/{re.escape(name)}"
    )
    assert re.fullmatch(shape, arn), f"CreateGroup returned an ARN of unexpected form: {arn!r}"

    before = rg.get_tags(Arn=arn)["Tags"]
    assert before == start_tags, f"GetTags after CreateGroup returned {before!r}"

    code, message = _refusal(lambda: rg.untag(Arn=arn, Keys=["goner", "aws:reserved-key"]))
    assert code == "BadRequestException", f"Untag with an aws: key answered {code!r}: {message!r}"
    assert message == "Tag keys must not start with 'aws:'", f"Untag with an aws: key: {message!r}"

    after_refusal = rg.get_tags(Arn=arn)["Tags"]
    assert after_refusal == start_tags, (
        f"the refused Untag still removed keys; GetTags now returns {after_refusal!r}"
    )

    removed = rg.untag(Arn=arn, Keys=["goner", "never-set"])
    assert sorted(removed["Keys"]) == ["goner", "never-set"], f"Untag echoed {removed['Keys']!r}"
    assert removed["Arn"] == arn, f"Untag echoed Arn {removed['Arn']!r}"
    final = rg.get_tags(Arn=arn)["Tags"]
    assert final == {"sim2real": CHECK, "keeper": "stays"}, f"GetTags after Untag returned {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
