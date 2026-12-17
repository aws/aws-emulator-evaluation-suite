"""update-configuration-unknown-property-rejected-revision-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-unknown-property-rejected-revision-unchanged"
GROUP = "configuration-revisions"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BASE = b"auto.create.topics.enable=true\n"
_UNKNOWN_KEY = "sample.not.a.broker.setting"
_LEGAL = _BASE + b"num.partitions=3\n"
_GONE = ("BadRequestException", "Configuration ARN does not exist.")
# The version list names every Kafka version the key was checked against; it grows over time.
_UNSUPPORTED = re.compile(
    rf"Key '{re.escape(_UNKNOWN_KEY)}' is not supported by at least one Apache Kafka version\. "
    r"Key checked against versions: \[[0-9a-z.]+(, [0-9a-z.]+)*\]"
)


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _revisions(msk, arn: str) -> list:
    out, token = [], None
    while True:
        kwargs = {"Arn": arn, **({"NextToken": token} if token else {})}
        page = msk.list_configuration_revisions(**kwargs)
        out.extend(r["Revision"] for r in page["Revisions"])
        token = page.get("NextToken")
        if not token:
            return sorted(out)


def _delete_configuration(ctx, msk, arn: str) -> None:
    """Delete the configuration and poll until DescribeConfiguration reads it not found."""
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + max(min((ctx.time_left() or 900.0), 300.0), 60.0)
    while True:
        try:
            state = msk.describe_configuration(Arn=arn)["State"]
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"configuration still reads {state!r} after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConfiguration naming an unknown server property is refused and adds no revision;
    the same update with a known property then becomes revision 2.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-configuration-properties.html
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfgrev-")

    created = msk.create_configuration(
        Name=name, KafkaVersions=[_KAFKA_VERSION], ServerProperties=_BASE
    )
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _delete_configuration(ctx, msk, a))
    arn_pattern = (
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:\d{{12}}:configuration/"
        rf"{re.escape(name)}/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}-\d+"
    )
    assert re.fullmatch(arn_pattern, arn), f"configuration Arn shape: {arn!r}"
    assert created["LatestRevision"]["Revision"] == 1, f"first revision {created['LatestRevision']!r}"

    bad = _BASE + f"{_UNKNOWN_KEY}=1\n".encode()
    got = _refusal(lambda: msk.update_configuration(Arn=arn, ServerProperties=bad))
    assert got[:2] == (400, "BadRequestException"), f"update with an unknown property: {got!r}"
    detail = json.loads(got[2])
    assert [{k: v for k, v in d.items() if k != "errorMessages"} for d in detail] == [
        {"name": _UNKNOWN_KEY, "value": "1"}
    ], f"refusal names {detail!r}, expected only the unknown key"
    assert len(detail[0]["errorMessages"]) == 1, f"error messages {detail[0]['errorMessages']!r}"
    assert _UNSUPPORTED.fullmatch(detail[0]["errorMessages"][0]), (
        f"refusal message {detail[0]['errorMessages'][0]!r}"
    )

    described = msk.describe_configuration(Arn=arn)
    assert described["LatestRevision"]["Revision"] == 1, (
        f"the refused update moved LatestRevision to {described['LatestRevision']!r}"
    )
    assert _revisions(msk, arn) == [1], f"revisions after the refusal: {_revisions(msk, arn)!r}"
    first = msk.describe_configuration_revision(Arn=arn, Revision=1)
    assert first["ServerProperties"] == _BASE, f"revision 1 holds {first['ServerProperties']!r}"

    updated = msk.update_configuration(Arn=arn, ServerProperties=_LEGAL)
    assert updated["LatestRevision"]["Revision"] == 2, (
        f"the legal update produced {updated['LatestRevision']!r}, expected revision 2"
    )
    assert _revisions(msk, arn) == [1, 2], f"revisions after the legal update: {_revisions(msk, arn)!r}"
    second = msk.describe_configuration_revision(Arn=arn, Revision=2)
    assert second["ServerProperties"] == _LEGAL, f"revision 2 holds {second['ServerProperties']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
