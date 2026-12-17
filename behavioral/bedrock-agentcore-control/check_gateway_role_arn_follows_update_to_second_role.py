"""gateway-role-arn-follows-update-to-second-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-role-arn-follows-update-to-second-role"
GROUP = "state"
SERVICES = ["bedrock-agentcore-control"]

_GATEWAY_ID = re.compile(r"^([0-9a-z][-]?){1,100}-[0-9a-z]{10}$")
_MISSING = ("Failed to retrieve gateway because it doesn't exist. Retry the request with a different "
            "resource identifier.")


def _service_role(ctx, iam, name):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    return arn


def _settled(control, gateway_id, budget=180):
    """GetGateway once the gateway has left CREATING and UPDATING."""
    deadline = time.monotonic() + budget
    while True:
        got = control.get_gateway(gatewayIdentifier=gateway_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the gateway stayed {got['status']!r} for {budget} s")
        time.sleep(2)


def _drop_gateway(control, gateway_id):
    def go():
        try:
            _settled(control, gateway_id)
            control.delete_gateway(gatewayIdentifier=gateway_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                control.get_gateway(gatewayIdentifier=gateway_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the gateway was still readable 180 s after its delete")

    return go


def _listed_ids(control):
    ids, token = set(), None
    for _ in range(30):
        page = control.list_gateways(**({"nextToken": token} if token else {}))
        ids.update(g["gatewayId"] for g in page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListGateways did not finish within 30 pages")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A gateway keeps the execution role CreateGateway named, UpdateGateway moves it to a second
    role that GetGateway then reports, and after DeleteGateway the gateway is gone and not updatable.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateGateway.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    stem = ctx.unique_name("sim2real-gwrole-")
    first_role = _service_role(ctx, iam, f"{stem}-a")
    second_role = _service_role(ctx, iam, f"{stem}-b")
    gateway_name = stem[:44]
    shape = {"protocolType": "MCP", "authorizerType": "AWS_IAM"}

    created = control.create_gateway(
        name=gateway_name, roleArn=first_role, tags={"sim2real": CHECK}, **shape)
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(_drop_gateway(control, gateway_id))
    assert _GATEWAY_ID.match(gateway_id), (
        f"CreateGateway returned a {len(gateway_id)}-character gatewayId outside the gateway id pattern"
    )
    assert created["roleArn"] == first_role, "CreateGateway echoed a different role than it was sent"

    before = _settled(control, gateway_id)
    assert before["status"] == "READY", f"the new gateway settled at {before['status']!r}"
    assert before["roleArn"] == first_role, "GetGateway reports a role other than the created one"

    control.update_gateway(gatewayIdentifier=gateway_id, name=gateway_name, roleArn=second_role, **shape)
    after = _settled(control, gateway_id)
    assert after["status"] == "READY", f"the updated gateway settled at {after['status']!r}"
    assert after["roleArn"] == second_role, (
        f"after UpdateGateway GetGateway still reports the "
        f"{'first' if after['roleArn'] == first_role else 'an unknown'} role, expected the second"
    )
    assert gateway_id in _listed_ids(control), "ListGateways does not list the updated gateway"

    control.delete_gateway(gatewayIdentifier=gateway_id)
    deadline = time.monotonic() + 180
    while True:
        try:
            control.get_gateway(gatewayIdentifier=gateway_id)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, "the gateway was still readable 180 s after its delete"
        time.sleep(2)
    assert gone == ("ResourceNotFoundException", _MISSING), f"GetGateway after delete answered {gone!r}"
    try:
        late = control.update_gateway(
            gatewayIdentifier=gateway_id, name=gateway_name, roleArn=first_role, **shape)
    except ClientError as exc:
        late_err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"UpdateGateway on a deleted gateway succeeded: {late['status']!r}")
    assert late_err == ("ResourceNotFoundException", _MISSING), (
        f"UpdateGateway on a deleted gateway answered {late_err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
