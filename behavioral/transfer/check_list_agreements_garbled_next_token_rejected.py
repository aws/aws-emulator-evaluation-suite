"""list-agreements-garbled-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agreements-garbled-next-token-rejected"
GROUP = "pagination"
SERVICES = ["transfer"]


def _refusal(fn):
    """(code, message, HTTP status) of a refused call; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _delete_server_and_wait(ctx, transfer, server_id):
    """Delete the server, then poll until DescribeServer no longer finds it."""
    try:
        transfer.delete_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(20.0, min(240.0, (ctx.time_left() or 240.0) - 5.0))
    while True:
        try:
            state = transfer.describe_server(ServerId=server_id)["Server"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"server {server_id} still reads {state!r} after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAgreements on an existing AS2 server refuses a NextToken it never issued with 400
    InvalidNextTokenException "Invalid nextToken", while the same listing without it succeeds.

    Reference: https://docs.aws.amazon.com/transfer/latest/APIReference/API_ListAgreements.html"""
    transfer = ctx.client("transfer")
    net = ctx.network()

    server_id = transfer.create_server(
        Protocols=["AS2"],
        ProtocolDetails={"As2Transports": ["HTTP"]},
        EndpointType="VPC",
        EndpointDetails={"VpcId": net.vpc_id, "SubnetIds": [net.subnet_ids[0]]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ServerId"]
    ctx.on_cleanup(lambda sid=server_id: _delete_server_and_wait(ctx, transfer, sid))
    assert isinstance(server_id, str) and len(server_id) == 19 and server_id.startswith("s-"), (
        f"CreateServer returned a server id of unexpected shape: {server_id!r}"
    )

    first = transfer.list_agreements(ServerId=server_id)
    assert first["Agreements"] == [], f"a new server listed agreements: {first['Agreements']!r}"
    assert "NextToken" not in first, f"an empty listing carried a NextToken: {first!r}"

    code, message, status = _refusal(
        lambda: transfer.list_agreements(ServerId=server_id, NextToken="bm90LWlzc3VlZC1ieS1hd3M=")
    )
    assert (code, message, status) == ("InvalidNextTokenException", "Invalid nextToken", 400), (
        f"an unissued NextToken was refused as {(code, message, status)!r}"
    )

    again = transfer.list_agreements(ServerId=server_id, MaxResults=1)
    assert again["Agreements"] == [], (
        f"the listing after the refused call returned {again['Agreements']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
