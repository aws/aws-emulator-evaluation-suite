"""configuration-name-outside-character-set-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-name-outside-character-set-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_PROPS = b"log.retention.hours=48\n"
_BAD_CHARS = "The parameter value contains one or more characters that are not valid."


def _settle(read, done, *, limit_s: float, what: str):
    """read() until done(value); first read at once, then every 2 s."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} not reached within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _remove(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        # a deleted configuration answers either not-found form, depending on whether its name is reused
        if err["Code"] != "NotFoundException" and err.get("Message") != "Configuration ARN does not exist.":
            raise


def _arn_of(ctx, name: str, arn) -> str:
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


def _own_names(msk, names: set[str], ctx) -> set[str]:
    """The subset of ``names`` ListConfigurations returns, paging until the token is gone."""
    found: set[str] = set()
    token = None
    while True:
        page = msk.list_configurations(**({"NextToken": token} if token else {}))
        found |= {c["Name"] for c in page.get("Configurations", []) if c["Name"] in names}
        token = page.get("NextToken")
        if not token or (ctx.time_left() or 900.0) < 30:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfiguration refuses a name holding an underscore, a dot or a space with
    BadRequestException and creates nothing, while a name of letters, digits and hyphens is created
    ACTIVE and read back intact.
    """
    msk = ctx.client("kafka")
    legal = ctx.unique_name("sim2real-cfg-chars-")
    made = msk.create_configuration(Name=legal, KafkaVersions=["3.9.x"], ServerProperties=_PROPS)
    ctx.on_cleanup(lambda a=made["Arn"]: _remove(msk, a))
    _arn_of(ctx, legal, made["Arn"])
    ready = _settle(
        lambda: msk.describe_configuration(Arn=made["Arn"]), lambda d: d.get("State") != "CREATING",
        limit_s=120.0, what="the configuration leaving CREATING",
    )
    assert (ready["State"], ready["Name"]) == ("ACTIVE", legal), (
        f"the legal name settled as {ready['State']!r} named {ready['Name']!r}"
    )

    refused = {
        "underscore": legal.replace("-", "_"),
        "dot": legal + ".v1",
        "space": legal + " v1",
    }
    for label, bad in refused.items():
        try:
            answer = msk.create_configuration(Name=bad, KafkaVersions=["3.9.x"], ServerProperties=_PROPS)
        except ClientError as exc:
            got = (
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"]["Code"],
                exc.response["Error"].get("Message"),
            )
            assert got == (400, "BadRequestException", _BAD_CHARS), (
                f"a name with a {label} was refused as {got!r}"
            )
            continue
        ctx.on_cleanup(lambda a=answer["Arn"]: _remove(msk, a))
        raise AssertionError(f"a name with a {label} was accepted as {answer['Name']!r}")

    listed = _settle(  # a new configuration may reach the listing after its create returns
        lambda: _own_names(msk, set(refused.values()) | {legal}, ctx), lambda names: legal in names,
        limit_s=60.0, what="the legal configuration in ListConfigurations",
    )
    assert listed == {legal}, f"ListConfigurations holds {sorted(listed)!r} of the names sent"
    again = msk.describe_configuration(Arn=made["Arn"])
    assert (again["State"], again["LatestRevision"]["Revision"]) == ("ACTIVE", 1), (
        f"the legal configuration reads {again['State']!r} at revision {again['LatestRevision']['Revision']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
