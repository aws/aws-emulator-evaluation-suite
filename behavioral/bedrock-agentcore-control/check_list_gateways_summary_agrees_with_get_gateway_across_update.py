"""list-gateways-summary-agrees-with-get-gateway-across-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateways-summary-agrees-with-get-gateway-across-update"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_FIELDS = (
    "authorizerType", "createdAt", "description", "gatewayId", "name", "protocolType", "status",
    "updatedAt",
)


def _gateway_role(ctx) -> str:
    """A role the gateway service may assume, carrying no permissions; deleted at the end."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-gwrel-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    return arn


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _settled(bac, gateway_id: str, *, budget_s: float = 180.0) -> dict:
    """GetGateway once the gateway has left CREATING and UPDATING; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_gateway(gatewayIdentifier=gateway_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _summary(bac, gateway_id: str) -> dict | None:
    """The ListGateways item for ``gateway_id``, following every page, or None."""
    kwargs: dict = {"maxResults": 50}
    while True:
        page = bac.list_gateways(**kwargs)
        for item in page["items"]:
            if item["gatewayId"] == gateway_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None
        kwargs["nextToken"] = token


def _agreeing(bac, gateway_id: str, *, budget_s: float = 60.0) -> tuple[dict, dict]:
    """Poll until the list item and GetGateway agree on every summary field; raise otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_gateway(gatewayIdentifier=gateway_id)
        item = _summary(bac, gateway_id)
        if item is not None and all(item.get(f) == got.get(f) for f in _FIELDS):
            return item, got
        if time.monotonic() > deadline:
            differing = (
                "absent from ListGateways" if item is None
                else {f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)}
            )
            raise AssertionError(f"ListGateways and GetGateway still disagree: {differing!r}")
        time.sleep(2)


def _delete_gateway(bac, gateway_id: str, *, budget_s: float = 180.0) -> None:
    """Delete the gateway once it is settled, then wait until GetGateway reports it gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = bac.get_gateway(gatewayIdentifier=gateway_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL"):
            try:
                bac.delete_gateway(gatewayIdentifier=gateway_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still {status!r} after {budget_s}s of teardown")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A gateway's ListGateways item agrees with GetGateway on every summary field, both after
    creation and after an update moves its description and updatedAt.
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)
    name = ctx.unique_name("sim2real-gwrel").replace("_", "-")[:48].strip("-")
    first_description = "sim2real gateway before its update"

    created = None
    for attempt in range(8):
        try:
            created = bac.create_gateway(
                name=name, description=first_description, roleArn=role_arn,
                protocolType="MCP", authorizerType="AWS_IAM", tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A freshly created role can take a few seconds before the service accepts it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _delete_gateway(bac, gid))
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"the gatewayId does not have the documented shape: {len(gateway_id)} chars"
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":gateway/{re.escape(gateway_id)}",
        created["gatewayArn"],
    ), "the gatewayArn is not this account's and Region's gateway ARN for the gatewayId"
    assert created["status"] in ("CREATING", "READY"), (
        f"CreateGateway reported status {created['status']!r}"
    )

    ready = _settled(bac, gateway_id)
    assert ready["status"] == "READY", f"the new gateway settled on {ready['status']!r}"
    item, got = _agreeing(bac, gateway_id)
    assert (item["name"], item["description"]) == (name, first_description), (
        f"the summary reports name/description {item['name']!r}/{item.get('description')!r}"
    )
    assert (item["authorizerType"], item["protocolType"], item["status"]) == (
        "AWS_IAM", "MCP", "READY"
    ), f"summary authorizer/protocol/status were {item['authorizerType']!r}/" \
       f"{item['protocolType']!r}/{item['status']!r}"
    assert item["createdAt"] <= item["updatedAt"], (
        f"createdAt {item['createdAt']!r} is after updatedAt {item['updatedAt']!r}"
    )

    second_description = "sim2real gateway after its update"
    bac.update_gateway(
        gatewayIdentifier=gateway_id, name=name, description=second_description,
        roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
    )
    updated = _settled(bac, gateway_id)
    assert updated["status"] == "READY", f"the updated gateway settled on {updated['status']!r}"
    item2, got2 = _agreeing(bac, gateway_id)
    assert item2["description"] == second_description, (
        f"after the update the summary description is {item2.get('description')!r}"
    )
    assert item2["createdAt"] == item["createdAt"], (
        f"the update moved createdAt from {item['createdAt']!r} to {item2['createdAt']!r}"
    )
    assert item2["updatedAt"] > got["updatedAt"], (
        f"the update left updatedAt at {item2['updatedAt']!r} (before: {got['updatedAt']!r})"
    )
    assert got2["gatewayId"] == gateway_id, "GetGateway answered for another gateway"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
