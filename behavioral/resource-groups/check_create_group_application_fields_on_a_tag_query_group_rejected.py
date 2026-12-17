"""create-group-application-fields-on-a-tag-query-group-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-application-fields-on-a-tag-query-group-rejected"
GROUP = "application-fields"
SERVICES = ["resource-groups"]

_UNSUPPORTED = ("BadRequestException", "Unsupported parameter for this operation")
_NOT_FOUND = ("NotFoundException", "The specified group does not exist")


def _gone_ok(undo):
    """Cleanup that runs ``undo()``; only the group's own NotFoundException counts as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateGroup refuses each application-group field (Criticality, Owner, DisplayName) on a
    tag-query group with BadRequestException and creates nothing; without them the group is made.

    Reference: https://docs.aws.amazon.com/ARG/latest/APIReference/API_CreateGroup.html
    """
    rg = ctx.client("resource-groups")
    query = {
        "Type": "TAG_FILTERS_1_0",
        "Query": json.dumps({
            "ResourceTypeFilters": ["AWS::AllSupported"],
            "TagFilters": [{"Key": "sim2real-app", "Values": ["intake"]}],
        }),
    }
    extras = {"Criticality": 2, "Owner": "intake-team", "DisplayName": "Intake Übersicht"}

    for member, value in extras.items():
        name = ctx.unique_name("sim2real-rgappx-")
        ctx.on_cleanup(_gone_ok(lambda n=name: rg.delete_group(Group=n)))
        got = _refusal(lambda: rg.create_group(
            Name=name, Description="intake services", ResourceQuery=query,
            Tags={"sim2real": name}, **{member: value},
        ))
        assert got == _UNSUPPORTED, f"CreateGroup with {member}={value!r} answered {got!r}"
        absent = _refusal(lambda: rg.get_group(Group=name))
        assert absent == _NOT_FOUND, f"after the refused {member} create, GetGroup answered {absent!r}"

    # The legal neighbour: the same request without the application-group fields succeeds.
    name = ctx.unique_name("sim2real-rgappok-")
    made = rg.create_group(Name=name, Description="intake services", ResourceQuery=query,
                           Tags={"sim2real": name})
    ctx.on_cleanup(_gone_ok(lambda: rg.delete_group(Group=name)))
    arn = made["Group"]["GroupArn"]
    want = rf"arn:aws[-a-z]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:group/{re.escape(name)}"
    assert re.fullmatch(want, arn), f"CreateGroup minted GroupArn of unexpected shape {arn!r}"
    got = rg.get_group(Group=arn)["Group"]
    assert (got["Name"], got.get("Description")) == (name, "intake services"), (
        f"GetGroup read back {got!r}"
    )
    stray = {m: got[m] for m in extras if m in got}
    assert stray == {}, f"a tag-query group reports application-group fields {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
