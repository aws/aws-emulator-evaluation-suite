"""tag-beyond-fifty-per-group-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tag-beyond-fifty-per-group-rejected'
GROUP = 'tagging'
SERVICES = ['resource-groups']

_LIMIT = 50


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
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group holds at most 50 tags: a Tag that would add a 51st key is refused whole, while
    overwriting a key at the limit succeeds and the 51st lands once a key is removed.

    Reference: https://docs.aws.amazon.com/general/latest/gr/arg.html
    """
    rg = ctx.client("resource-groups")
    name = ctx.unique_name("sim2real-rg-tagcap-")
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": f"{name}-members", "Values": ["none"]}],
        }),
    }
    created = rg.create_group(Name=name, ResourceQuery=query, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=name), "NotFoundException"))
    arn = created["Group"]["GroupArn"]
    shape = (
        rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":group/{re.escape(name)}"
    )
    assert re.fullmatch(shape, arn), f"CreateGroup returned an ARN of unexpected form: {arn!r}"

    filler = {f"slot-{i:02d}": f"v{i}" for i in range(1, _LIMIT)}
    rg.tag(Arn=arn, Tags=filler)
    at_limit = rg.get_tags(Arn=arn)["Tags"]
    assert at_limit == {"sim2real": CHECK, **filler}, (
        f"after filling to {_LIMIT}, GetTags holds {len(at_limit)} tags: {sorted(at_limit)!r}"
    )

    overwrite = rg.tag(Arn=arn, Tags={"slot-01": "rewritten"})
    assert overwrite["Tags"] == {"slot-01": "rewritten"}, f"overwrite echoed {overwrite['Tags']!r}"

    extra = {"slot-extra": "one-too-many", "slot-02": "changed-with-extra"}
    code, message = _refusal(lambda: rg.tag(Arn=arn, Tags=extra))
    assert code == "BadRequestException", f"a 51st tag key answered {code!r}: {message!r}"
    assert message == f"Only {_LIMIT} tags allowed per group", f"a 51st tag key gave {message!r}"

    after_refusal = rg.get_tags(Arn=arn)["Tags"]
    expected = {"sim2real": CHECK, **filler, "slot-01": "rewritten"}
    assert after_refusal == expected, (
        f"the refused Tag changed the group: extra={after_refusal.get('slot-extra')!r}, "
        f"slot-02={after_refusal.get('slot-02')!r}, count={len(after_refusal)}"
    )

    rg.untag(Arn=arn, Keys=["slot-49"])
    retried = rg.tag(Arn=arn, Tags=extra)
    assert retried["Tags"] == extra, f"the retried Tag echoed {retried['Tags']!r}"
    final = rg.get_tags(Arn=arn)["Tags"]
    expected.pop("slot-49")
    expected.update(extra)
    assert final == expected, (
        f"after freeing a slot GetTags holds {len(final)} tags, differing in "
        f"{sorted(set(final.items()) ^ set(expected.items()))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
