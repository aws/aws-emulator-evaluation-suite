"""configuration-name-held-while-deleting-then-reusable-with-new-arn."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-name-held-while-deleting-then-reusable-with-new-arn"
GROUP = "configuration"
SERVICES = ["kafka"]

_OLD_PROPS = b"num.partitions=2\n"
_NEW_PROPS = b"num.partitions=5\nlog.retention.hours=12\n"
_TAKEN = (409, "ConflictException", "A resource with this name already exists.")
_GONE = (400, "BadRequestException", "Configuration ARN does not exist.")
_SUPERSEDED = (404, "NotFoundException", "The requested resource doesn’t exist.")


def _drop(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        # a deleted configuration answers either not-found form, depending on whether its name is reused
        if err["Code"] != "NotFoundException" and err.get("Message") != "Configuration ARN does not exist.":
            raise


def _arn_suffix(ctx, name: str, arn) -> str:
    """Assert ``arn`` is this run's configuration ARN for ``name``; return its trailing id segment."""
    found = re.fullmatch(
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/"
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d+)",
        arn or "",
    )
    assert found, (
        "CreateConfiguration answered an ARN not of the form "
        f"arn:<partition>:kafka:<region>:<account>:configuration/<name>/<uuid>-<n> ({len(arn or '')} chars)"
    )
    return found.group(1)


def _refusal(fn) -> tuple[int, str, str]:
    """(status, Code, Message) of the ClientError fn raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the call was expected to be refused but answered {answer.get('Arn')!r}")


def _await_gone(msk, arn: str, limit_s: float) -> tuple[int, str, str]:
    """Read the configuration until DescribeConfiguration refuses it; return that refusal."""
    stop = time.monotonic() + limit_s
    while True:
        try:
            state = msk.describe_configuration(Arn=arn)["State"]
        except ClientError as exc:
            return (
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"],
                exc.response["Error"].get("Message", ""),
            )
        assert state == "DELETING", f"a deleted configuration read back as {state!r}"
        if time.monotonic() >= stop:
            raise AssertionError(f"the deleted configuration still read DELETING after {limit_s:.0f}s")
        time.sleep(2.0)


def _arns_named(msk, name: str, ctx) -> list[str]:
    """Every listed configuration ARN carrying ``name``, paging until the token is gone."""
    arns: list[str] = []
    token = None
    while True:
        page = msk.list_configurations(**({"NextToken": token} if token else {}))
        arns += [c["Arn"] for c in page.get("Configurations", []) if c["Name"] == name]
        token = page.get("NextToken")
        if not token or (ctx.time_left() or 900.0) < 30:
            return arns


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted configuration keeps its name taken (ConflictException) while it still reads; once
    gone, the name creates a new configuration under a new ARN at revision 1, and the old ARN answers
    NotFoundException to every read and write.
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfg-reuse-")
    old = msk.create_configuration(Name=name, KafkaVersions=["3.9.x"], ServerProperties=_OLD_PROPS)
    old_arn = old["Arn"]
    ctx.on_cleanup(lambda a=old_arn: _drop(msk, a))
    old_id = _arn_suffix(ctx, name, old_arn)
    assert old["State"] == "ACTIVE", f"the first configuration was created {old['State']!r}"

    deleting = msk.delete_configuration(Arn=old_arn)
    assert (deleting["Arn"], deleting["State"]) == (old_arn, "DELETING"), (
        f"DeleteConfiguration answered state {deleting['State']!r}"
    )
    try:
        early = msk.create_configuration(Name=name, KafkaVersions=["3.9.x"], ServerProperties=_NEW_PROPS)
    except ClientError as exc:
        got = (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
        assert got == _TAKEN, f"reusing the name of a configuration being deleted was refused as {got!r}"
        early = None
    if early is not None:
        ctx.on_cleanup(lambda a=early["Arn"]: _drop(msk, a))
        raise AssertionError("the name of a configuration still being deleted was accepted for a new one")

    gone = _await_gone(msk, old_arn, 180.0)
    assert gone == _GONE, f"the deleted configuration's read was refused as {gone!r}"

    new = msk.create_configuration(Name=name, KafkaVersions=["3.9.x"], ServerProperties=_NEW_PROPS)
    new_arn = new["Arn"]
    ctx.on_cleanup(lambda a=new_arn: _drop(msk, a))
    new_id = _arn_suffix(ctx, name, new_arn)
    assert new_id != old_id, "the recreated configuration was given the deleted one's ARN id segment"
    assert (new["Name"], new["State"], new["LatestRevision"]["Revision"]) == (name, "ACTIVE", 1), (
        f"the recreated configuration answered {new['Name']!r} {new['State']!r} "
        f"revision {new['LatestRevision']['Revision']!r}"
    )
    stored = msk.describe_configuration_revision(Arn=new_arn, Revision=1)["ServerProperties"]
    assert stored == _NEW_PROPS, f"the recreated revision 1 holds {stored!r}"

    for what, call in (
        ("DescribeConfiguration", lambda: msk.describe_configuration(Arn=old_arn)),
        ("DescribeConfigurationRevision", lambda: msk.describe_configuration_revision(Arn=old_arn, Revision=1)),
        ("UpdateConfiguration", lambda: msk.update_configuration(Arn=old_arn, ServerProperties=_OLD_PROPS)),
    ):
        got = _refusal(call)
        assert got == _SUPERSEDED, f"{what} on the deleted ARN after its name was reused answered {got!r}"

    stop = time.monotonic() + 60.0
    listed = _arns_named(msk, name, ctx)
    while listed != [new_arn] and time.monotonic() < stop:  # the listing may trail the create
        time.sleep(2.0)
        listed = _arns_named(msk, name, ctx)
    assert listed == [new_arn], f"ListConfigurations lists {len(listed)} configuration(s) under the name"
    latest = msk.describe_configuration(Arn=new_arn)["LatestRevision"]["Revision"]
    assert latest == 1, f"the refused update on the old ARN moved the new configuration to revision {latest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
