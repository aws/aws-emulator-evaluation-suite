"""create-alias-settings-read-back-by-describe-and-list-aliases."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-settings-read-back-by-describe-and-list-aliases"
GROUP = "state"
SERVICES = ["gamelift"]

_ALIAS_ID = re.compile(r"^alias-[a-zA-Z0-9-]+$")
# A well-formed fleet id that names no fleet: a SIMPLE alias is accepted before its fleet is resolved.
_UNBOUND_FLEET = "fleet-0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"


def _teardown(undo, *not_found: str):
    """Run ``undo``; a refusal other than the resource's own not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The (code, message) that ``fn`` is refused with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _refused_once_gone(fn, budget_s: float = 60.0):
    """The (code, message) ``fn`` is refused with, reading again while a delete is still landing."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"still readable {budget_s:.0f}s after its delete: {answer!r}")
        time.sleep(2.0)


def _left(ctx) -> float:
    left = ctx.time_left()
    return 600.0 if left is None else left


def _listed(ctx, gl, keep, **filters) -> dict:
    """ListAliases items whose AliasId ``keep`` accepts, by AliasId, paged to the last token."""
    found, token = {}, None
    while _left(ctx) > 30.0:
        page = gl.list_aliases(**filters, **({"NextToken": token} if token else {}))
        found.update({a["AliasId"]: a for a in page["Aliases"] if keep(a["AliasId"])})
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListAliases {filters!r} still paging when the check ran out of time")


def _view(alias: dict) -> dict:
    return {k: alias.get(k) for k in ("AliasId", "AliasArn", "Name", "Description", "RoutingStrategy")}


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two aliases may share a Name: DescribeAlias by id and ARN reads each back, ListAliases by the
    Name lists both but no other Name's alias, by RoutingStrategyType only the match, and refuses both
    filters together; a deleted alias no longer describes or lists under the Name.
    """
    gl = ctx.client("gamelift")
    name = ctx.unique_name("sim2real-alias-pair-")
    sent = {
        "TERMINAL": {"Description": "terminal alias of the pair",
                     "RoutingStrategy": {"Type": "TERMINAL", "Message": "servers are closed for upkeep"}},
        "SIMPLE": {"Description": "simple alias of the pair",
                   "RoutingStrategy": {"Type": "SIMPLE", "FleetId": _UNBOUND_FLEET}},
    }
    made = {}
    for kind, body in sent.items():
        alias = gl.create_alias(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **body)["Alias"]
        ctx.on_cleanup(_teardown(lambda a=alias["AliasId"]: gl.delete_alias(AliasId=a), "NotFoundException"))
        made[kind] = alias
    ids = {kind: a["AliasId"] for kind, a in made.items()}
    other = ctx.unique_name("sim2real-alias-other-")
    control = gl.create_alias(
        Name=other, Description="alias under another name", Tags=[{"Key": "sim2real", "Value": CHECK}],
        RoutingStrategy={"Type": "TERMINAL", "Message": "another alias"},
    )["Alias"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_alias(AliasId=control["AliasId"]), "NotFoundException"))
    assert ids["TERMINAL"] != ids["SIMPLE"], f"two creates with one Name answered one id {ids!r}"

    expected = {}
    for kind, alias in made.items():
        alias_id, arn = alias["AliasId"], alias["AliasArn"]
        assert _ALIAS_ID.match(alias_id), f"CreateAlias answered an AliasId shaped {alias_id!r}"
        # An alias ARN leaves its account field empty.
        parts = arn.split(":")
        assert parts[:1] + parts[2:] == ["arn", "gamelift", ctx.region, "", f"alias/{alias_id}"], (
            f"AliasArn {arn!r} is not arn:<partition>:gamelift:<region>::alias/<AliasId>"
        )
        expected[kind] = {"AliasId": alias_id, "AliasArn": arn, "Name": name, **sent[kind]}
        by_id = _view(gl.describe_alias(AliasId=alias_id)["Alias"])
        assert by_id == expected[kind], f"DescribeAlias by id read {by_id!r}, expected {expected[kind]!r}"
        by_arn = _view(gl.describe_alias(AliasId=arn)["Alias"])
        assert by_arn == expected[kind], f"DescribeAlias by ARN read {by_arn!r}, expected {expected[kind]!r}"

    want_all = {expected[k]["AliasId"]: expected[k] for k in expected}
    mine = set(want_all)
    stop = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        both = {a: _view(v) for a, v in _listed(ctx, gl, lambda _a: True, Name=name).items()}
        if both == want_all or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert both == want_all, f"ListAliases(Name) read {both!r}, expected {want_all!r}"
    want_other = {control["AliasId"]: _view(control)}
    stop = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        alone = {a: _view(v) for a, v in _listed(ctx, gl, lambda _a: True, Name=other).items()}
        if alone == want_other or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert alone == want_other, f"ListAliases(Name) of the other alias read {alone!r}, expected {want_other!r}"
    for kind in sent:
        only = {a: _view(v) for a, v in _listed(ctx, gl, mine.__contains__, RoutingStrategyType=kind).items()}
        assert only == {ids[kind]: expected[kind]}, (
            f"ListAliases(RoutingStrategyType={kind}) holds of the pair {only!r}"
        )
    got = _refused(lambda: gl.list_aliases(Name=name, RoutingStrategyType="TERMINAL"))
    assert got == (
        "InvalidRequestException",
        "Only one of 'name' or 'routingStrategyType' attributes can be specified at the same time "
        "when listing aliases.",
    ), f"ListAliases with both Name and RoutingStrategyType answered {got!r}"

    gl.delete_alias(AliasId=ids["TERMINAL"])
    got = _refused_once_gone(lambda: gl.describe_alias(AliasId=ids["TERMINAL"]))
    assert got == ("NotFoundException", f"Alias ({ids['TERMINAL']}) not found"), (
        f"DescribeAlias on the deleted alias answered {got!r}"
    )
    kept = _view(gl.describe_alias(AliasId=ids["SIMPLE"])["Alias"])
    assert kept == expected["SIMPLE"], f"the alias sharing the Name now reads {kept!r}"
    want_kept = {ids["SIMPLE"]: expected["SIMPLE"]}
    stop = time.monotonic() + min(60.0, _left(ctx) - 60.0)
    while True:
        remaining = {a: _view(v) for a, v in _listed(ctx, gl, lambda _a: True, Name=name).items()}
        if remaining == want_kept or time.monotonic() > stop:
            break
        time.sleep(2.0)
    assert remaining == want_kept, f"after one delete ListAliases(Name) read {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
