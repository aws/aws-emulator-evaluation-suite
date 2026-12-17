"""update-configuration-section-mode-outside-one-or-three-rejected."""
from __future__ import annotations

import base64
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-section-mode-outside-one-or-three-rejected"
GROUP = "validation"
SERVICES = ["mq"]


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _sectioned(mode: int) -> str:
    """RabbitMQ configuration data with one instance-specific section for m7g.large."""
    tag = "{{m7g.large.%d}}" % mode
    return f"connection_max = 1000\n\n{tag}\nconnection_max = 2000\n{tag}\n"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _revisions(mq, config_id: str) -> list[int]:
    numbers: list[int] = []
    token = None
    while True:
        kwargs = {"ConfigurationId": config_id}
        if token:
            kwargs["NextToken"] = token
        page = mq.list_configuration_revisions(**kwargs)
        numbers.extend(r["Revision"] for r in page["Revisions"])
        token = page.get("NextToken")
        if not token:
            return sorted(numbers)


def _delete_configuration(mq, config_id: str) -> None:
    try:
        mq.delete_configuration(ConfigurationId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A RabbitMQ 4 configuration section whose mode is neither 1 nor 3 is refused with
    BadRequestException and adds no revision, while the same section with mode 1 is accepted.

    Reference: https://docs.aws.amazon.com/amazon-mq/latest/developer-guide/configure-resource-limits.html
    """
    mq = ctx.client("mq")
    name = ctx.unique_name("sim2real-mqsect-")
    created = mq.create_configuration(
        EngineType="RABBITMQ",
        EngineVersion="4.2",
        Name=name,
        Tags={"sim2real": CHECK},
    )
    config_id = created["Id"]
    ctx.on_cleanup(lambda cid=config_id: _delete_configuration(mq, cid))
    assert re.fullmatch(r"c-[0-9a-f-]+", config_id), f"configuration id has shape {config_id!r}"
    assert created["LatestRevision"]["Revision"] == 1, (
        f"a new configuration started at {created['LatestRevision']!r}, expected revision 1"
    )

    accepted = mq.update_configuration(ConfigurationId=config_id, Data=_b64(_sectioned(1)))
    assert accepted["LatestRevision"]["Revision"] == 2, (
        f"a single-instance section update landed as {accepted['LatestRevision']!r}, expected 2"
    )

    refused_data = _sectioned(2)
    line = refused_data.split("\n").index("{{m7g.large.2}}") + 1
    code, message = _refusal(
        lambda: mq.update_configuration(ConfigurationId=config_id, Data=_b64(refused_data))
    )
    expected = (
        "The specified configuration data could not be parsed for reason "
        f"[invalid section [m7g.large.2] at line {line}]. Check your syntax."
    )
    assert (code, message) == ("BadRequestException", expected), (
        f"a section with mode 2 was refused with {(code, message)!r}"
    )

    after = _revisions(mq, config_id)
    assert after == [1, 2], f"revisions after the refused update are {after!r}, expected [1, 2]"
    latest = mq.describe_configuration(ConfigurationId=config_id)["LatestRevision"]["Revision"]
    assert latest == 2, f"the refused update moved LatestRevision to {latest!r}, expected 2"
    stored = mq.describe_configuration_revision(
        ConfigurationId=config_id, ConfigurationRevision="2"
    )
    decoded = base64.b64decode(stored["Data"]).decode("utf-8")
    assert "{{m7g.large.1}}" in decoded, (
        f"revision 2 no longer holds the accepted section: {decoded!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
