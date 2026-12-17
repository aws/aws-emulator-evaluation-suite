"""update-configuration-strips-disallowed-activemq-element-with-warning."""
from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configuration-strips-disallowed-activemq-element-with-warning"
GROUP = "state"
SERVICES = ["mq"]

_NS = "http://activemq.apache.org/schema/core"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _broker_xml(extra: str = "") -> str:
    return (
        f'<broker xmlns="{_NS}">'
        '<plugins><forcePersistencyModeBrokerPlugin persistenceFlag="true"/></plugins>'
        f"{extra}</broker>"
    )


def _local_names(xml_text: str) -> set[str]:
    root = ET.fromstring(xml_text)
    return {el.tag.rsplit("}", 1)[-1] for el in root.iter()}


def _delete_configuration(mq, config_id: str) -> None:
    try:
        mq.delete_configuration(ConfigurationId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateConfiguration removes an element ActiveMQ configurations do not permit, names it in
    Warnings as DISALLOWED_ELEMENT_REMOVED, and stores the revision without it.

    Reference: https://docs.aws.amazon.com/amazon-mq/latest/developer-guide/permitted-elements.html
    Reference: https://docs.aws.amazon.com/amazon-mq/latest/api-reference/configurations-configuration-id.html
    """
    mq = ctx.client("mq")
    name = ctx.unique_name("sim2real-mqsan-")
    created = mq.create_configuration(
        EngineType="ACTIVEMQ", EngineVersion="5.19", Name=name, Tags={"sim2real": CHECK}
    )
    config_id = created["Id"]
    ctx.on_cleanup(lambda cid=config_id: _delete_configuration(mq, cid))
    assert re.fullmatch(r"c-[0-9a-f-]+", config_id), f"configuration id has shape {config_id!r}"

    clean = mq.update_configuration(ConfigurationId=config_id, Data=_b64(_broker_xml()))
    assert clean["LatestRevision"]["Revision"] == 2, (
        f"the permitted-only update landed as {clean['LatestRevision']!r}, expected revision 2"
    )
    assert clean.get("Warnings", []) == [], (
        f"a configuration of permitted elements drew warnings {clean.get('Warnings')!r}"
    )

    dirty = mq.update_configuration(
        ConfigurationId=config_id,
        Data=_b64(_broker_xml('<managementContext><managementContext createConnector="false"/>'
                              "</managementContext>")),
    )
    assert dirty["LatestRevision"]["Revision"] == 3, (
        f"the sanitized update landed as {dirty['LatestRevision']!r}, expected revision 3"
    )
    warnings = dirty.get("Warnings")
    assert warnings == [{"ElementName": "managementContext", "Reason": "DISALLOWED_ELEMENT_REMOVED"}], (
        f"warnings for a disallowed managementContext element were {warnings!r}"
    )

    stored = mq.describe_configuration_revision(
        ConfigurationId=config_id, ConfigurationRevision="3"
    )
    names = _local_names(base64.b64decode(stored["Data"]).decode("utf-8"))
    assert "managementContext" not in names, (
        f"revision 3 still holds the disallowed element; elements are {sorted(names)!r}"
    )
    assert "forcePersistencyModeBrokerPlugin" in names, (
        f"revision 3 lost the permitted plugin; elements are {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
