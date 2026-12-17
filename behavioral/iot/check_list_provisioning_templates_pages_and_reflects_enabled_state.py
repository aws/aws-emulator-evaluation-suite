"""list-provisioning-templates-pages-and-reflects-enabled-state."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-provisioning-templates-pages-and-reflects-enabled-state"
GROUP = "pagination"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_BODY = json.dumps(
    {
        "Parameters": {
            "SerialNumber": {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "thing": {
                "Type": "AWS::IoT::Thing",
                "Properties": {"ThingName": {"Ref": "SerialNumber"}},
            },
            "certificate": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {
                    "CertificateId": {"Ref": "AWS::IoT::Certificate::Id"},
                    "Status": "ACTIVE",
                },
            },
        },
    }
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_template(iot, name: str, role_arn: str, enabled: bool) -> None:
    """Create a template, retrying while the new role is not yet usable by the service."""
    for attempt in range(8):
        try:
            iot.create_provisioning_template(
                templateName=name,
                description=f"sim2real {name}",
                templateBody=_BODY,
                enabled=enabled,
                provisioningRoleArn=role_arn,
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidRequestException" and "role" in err["Message"].lower()
            if not retryable or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _own_listing(iot, own: set[str]) -> tuple[dict[str, dict], list[str]]:
    """Own templates by name from a one-per-page walk, and every own name in the order seen."""
    found: dict[str, dict] = {}
    order: list[str] = []
    kwargs = {"maxResults": 1}
    for _ in range(500):
        page = iot.list_provisioning_templates(**kwargs)
        items = page["templates"]
        assert len(items) <= 1, f"maxResults=1 returned {len(items)} templates on one page"
        for t in items:
            if t["templateName"] in own:
                order.append(t["templateName"])
                found[t["templateName"]] = t
        token = page.get("nextToken")
        if not token:
            return found, order
        kwargs["nextToken"] = token
    raise AssertionError("ListProvisioningTemplates had not ended after 500 pages")


def _poll(iot, own: set[str], want, budget_s: float = 60.0):
    """Walk until ``want(found)`` holds or the budget ends; return the last walk."""
    deadline = time.monotonic() + budget_s
    while True:
        found, order = _own_listing(iot, own)
        if want(found) or time.monotonic() > deadline:
            return found, order
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProvisioningTemplates walked one template per page lists each template exactly once with
    the enabled flag and default FLEET_PROVISIONING type it holds, and follows an enable update.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-ptlist-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    stem = ctx.unique_name("sim2real-pt-")
    on_name, off_name = f"{stem}-on", f"{stem}-off"
    for name, enabled in ((on_name, True), (off_name, False)):
        _create_template(iot, name, role_arn, enabled)
        ctx.on_cleanup(
            _teardown(
                lambda n=name: iot.delete_provisioning_template(templateName=n),
                "ResourceNotFoundException",
            )
        )
    own = {on_name, off_name}

    found, order = _poll(iot, own, lambda f: set(f) == own)
    assert sorted(order) == sorted(own), (
        f"the walk listed own templates {order!r}, expected each of {sorted(own)!r} exactly once"
    )
    states = {n: (found[n]["enabled"], found[n]["type"]) for n in found}
    assert states == {on_name: (True, "FLEET_PROVISIONING"), off_name: (False, "FLEET_PROVISIONING")}, (
        f"listed (enabled, type) per template were {states!r}"
    )
    assert found[off_name]["description"] == f"sim2real {off_name}", (
        f"listed description was {found[off_name].get('description')!r}"
    )

    iot.update_provisioning_template(templateName=off_name, enabled=True)
    found, order = _poll(iot, own, lambda f: f.get(off_name, {}).get("enabled") is True)
    assert found[off_name]["enabled"] is True, (
        f"after enabling, the listing still reports enabled={found[off_name]['enabled']!r}"
    )
    assert sorted(order) == sorted(own), f"after the update the walk listed {order!r}"
    described = iot.describe_provisioning_template(templateName=off_name)
    assert described["enabled"] is True, f"DescribeProvisioningTemplate says {described['enabled']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
