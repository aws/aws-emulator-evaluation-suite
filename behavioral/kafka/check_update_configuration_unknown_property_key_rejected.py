"""update-configuration-unknown-property-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-unknown-property-key-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_BASE = b"log.retention.hours=24\n"
_LEAD = "Key 'replica.quorum.flavour' is not supported by at least one Apache Kafka version. Key checked against versions: ["
_VERSION = re.compile(r"\d+\.\d+\.(?:\d+|x)(?:\.[a-z]+)?")


def _await(read, settled, *, limit_s: float, what: str):
    """read() until settled(value); reads at once, then sleeps 2 s between reads."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} not reached within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _drop_configuration(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError fn raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but answered {answer.get('LatestRevision')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConfiguration refuses server properties naming a key no Kafka version defines, with one
    per-property entry naming the Kafka versions it checked (3.9.x among them), and adds no revision;
    the same update without that line lands as revision 2.
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfg-unknown-")
    arn = msk.create_configuration(Name=name, KafkaVersions=["3.9.x"], ServerProperties=_BASE)["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop_configuration(msk, a))
    first = _await(
        lambda: msk.describe_configuration(Arn=arn), lambda d: d.get("State") != "CREATING",
        limit_s=120.0, what="the configuration leaving CREATING",
    )
    assert first["State"] == "ACTIVE", f"the configuration settled in {first['State']!r}"

    legal = _BASE + b"num.partitions=3\n"
    code, message = _refusal(
        lambda: msk.update_configuration(Arn=arn, ServerProperties=legal + b"replica.quorum.flavour=7\n")
    )
    assert code == "BadRequestException", f"an update setting an undefined key answered {code!r}: {message!r}"
    reason = message.partition('"errorMessages" : [ "')[2].rpartition('" ]')[0]
    checked = reason[len(_LEAD):-1].split(", ") if reason.startswith(_LEAD) and reason.endswith("]") else []
    assert checked, f"the refusal's reason {reason!r} does not list the versions it checked"
    odd = [v for v in checked if not _VERSION.fullmatch(v)]
    assert odd == [], f"the refusal lists entries {odd!r} that are not Apache Kafka versions"
    assert "3.9.x" in checked, (
        f"the refusal checks versions {checked!r}, without the configuration's own 3.9.x"
    )
    entry = _LEAD + ", ".join(checked) + "]"
    expected = (
        '[ {\n  "name" : "replica.quorum.flavour",\n  "value" : "7",\n'
        f'  "errorMessages" : [ "{entry}" ]\n}} ]'
    )
    assert message == expected, f"the refusal's message was {message!r}"
    assert json.loads(message)[0]["errorMessages"] == [entry], f"the message is not one JSON entry: {message!r}"
    unchanged = msk.describe_configuration(Arn=arn)["LatestRevision"]["Revision"]
    assert unchanged == 1, f"the refused update moved the latest revision to {unchanged!r}"

    accepted = msk.update_configuration(Arn=arn, ServerProperties=legal)
    assert accepted["LatestRevision"]["Revision"] == 2, (
        f"the update without the undefined key answered revision {accepted['LatestRevision'].get('Revision')!r}"
    )
    stored = msk.describe_configuration_revision(Arn=arn, Revision=2)["ServerProperties"]
    assert stored == legal, f"revision 2 holds {stored!r}, sent {legal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
