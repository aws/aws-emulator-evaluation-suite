"""tag-resource-configuration-arn-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-configuration-arn-rejected"
GROUP = "configuration-tagging"
SERVICES = ["kafka"]

_PROPS = b"unclean.leader.election.enable=false\n"
_GONE = ("BadRequestException", "Configuration ARN does not exist.")


def _remove_configuration(kafka, arn: str) -> None:
    """Delete the configuration; only the service's answer for an unknown ARN counts as gone."""
    try:
        kafka.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        if (err.get("Code"), err.get("Message")) != _GONE:
            raise


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _settle(read, done, what: str, budget_s: float = 90.0):
    """Read until done(value) holds; reads at once, then every 2 s, and raises when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Configurations are not taggable: TagResource and ListTagsForResource refuse a live
    configuration's ARN as an invalid resource, unlike a cluster ARN, which is looked up.
    """
    kafka = ctx.client("kafka")
    name = ctx.unique_name("sim2real-msk-cfgtag-")

    created = kafka.create_configuration(Name=name, ServerProperties=_PROPS)
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _remove_configuration(kafka, a))
    assert re.fullmatch(
        rf"arn:[^:]+:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/[0-9a-f-]+",
        arn,
    ), f"configuration ARN shape: {arn!r}"

    _settle(
        lambda: kafka.describe_configuration(Arn=arn),
        lambda d: d["State"] == "ACTIVE",
        "DescribeConfiguration State",
    )
    tagged = _refusal(lambda: kafka.tag_resource(ResourceArn=arn, Tags={"sim2real": CHECK}))
    assert tagged == ("BadRequestException", "Invalid input resource arn"), (
        f"TagResource on the configuration ARN answered {tagged!r}"
    )
    listed = _refusal(lambda: kafka.list_tags_for_resource(ResourceArn=arn))
    assert listed == ("BadRequestException", "Invalid input resource arn"), (
        f"ListTagsForResource on the configuration ARN answered {listed!r}"
    )

    # A cluster ARN of the same account and Region passes the resource-type check and is looked up.
    cluster_arn = (
        f"arn:aws:kafka:{ctx.region}:{ctx.account}:cluster/{name}/"
        f"{uuid.uuid5(uuid.NAMESPACE_URL, name)}-2"
    )
    unknown = _refusal(lambda: kafka.tag_resource(ResourceArn=cluster_arn, Tags={"sim2real": CHECK}))
    assert unknown == ("NotFoundException", "Resource was not found"), (
        f"TagResource on an unknown cluster ARN answered {unknown!r}"
    )

    described = kafka.describe_configuration(Arn=arn)
    assert (described["Arn"], described["State"]) == (arn, "ACTIVE"), (
        f"the refused configuration reads back as {described['State']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
