"""source-endpoint-client-token-replay-returns-same-endpoint."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-endpoint-client-token-replay-returns-same-endpoint'
GROUP = 'source-endpoints'
SERVICES = ['mediaconnect']

_ENDPOINT_ARN = re.compile(r"arn:aws[a-z-]*:mediaconnect:[a-z0-9-]+:\d{12}:sourceEndpoint:[a-z0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the endpoint's not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _srt_listener(name: str) -> dict:
    return {
        "Standard": {
            "Name": name,
            "SourceNetworkingConfiguration": {
                "Public": {"SourceAllowRules": [{"Cidr": "203.0.113.0/24"}]}
            },
            "ProtocolConfiguration": {
                "SrtListener": {
                    "SourceListenerPort": 7000,
                    "SourceAddress": "203.0.113.10",
                    "MinimumLatencyMilliseconds": 200,
                }
            },
        }
    }


def _arns_listed(mc, name: str) -> list[str]:
    """ARNs of every source endpoint whose name contains ``name``, across all pages."""
    arns, token = [], None
    while True:
        kwargs = {"Filters": [{"NameContains": [name]}]}
        if token:
            kwargs["NextToken"] = token
        page = mc.list_source_endpoints(**kwargs)
        arns.extend(row["Arn"] for row in page["SourceEndpoints"])
        token = page.get("NextToken")
        if not token:
            return arns


def _until(read, done, ctx, what: str):
    """Re-read until ``done(value)``, bounded by the time the check has left."""
    budget = max(30.0, min(180.0, ctx.time_left() - 90.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _deregister_and_wait(mc, ctx, arn: str) -> None:
    mc.deregister_source_endpoint(Arn=arn)
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 30.0))
    while True:
        try:
            mc.get_source_endpoint(Arn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"source endpoint {arn} still readable after deregistering")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating RegisterSourceEndpoint with the same client token returns the endpoint the first
    call registered instead of registering a second one.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_RegisterSourceEndpoint.html
    """
    mc = ctx.client("mediaconnect")
    name = ctx.unique_name("sim2real-behav-srctok-")
    token = str(uuid.uuid4())
    request = {
        "Configuration": _srt_listener(name),
        "Description": "srt listener registered idempotently",
        "ClientToken": token,
        "Tags": {"sim2real": CHECK},
    }

    first = mc.register_source_endpoint(**request)["SourceEndpoint"]
    arn = first["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _deregister_and_wait(mc, ctx, a), "NotFoundException"))
    assert _ENDPOINT_ARN.fullmatch(arn), f"the first register minted an ARN of shape {arn!r}"
    assert arn.rsplit(":", 1)[1] == first["Id"], (
        f"the endpoint id {first['Id']!r} is not the last segment of its ARN"
    )

    second = mc.register_source_endpoint(**request)["SourceEndpoint"]
    if second["Arn"] != arn:
        ctx.on_cleanup(
            _teardown(lambda a=second["Arn"]: _deregister_and_wait(mc, ctx, a), "NotFoundException")
        )
    assert second["Arn"] == arn, (
        f"the replayed token registered {second['Arn']!r} instead of returning {arn!r}"
    )
    assert (second["Id"], second["Name"]) == (first["Id"], name), (
        f"the replay answered id/name {second['Id']!r}/{second['Name']!r}"
    )

    listener = mc.get_source_endpoint(Arn=arn)["SourceEndpoint"]["Configuration"]["Standard"][
        "ProtocolConfiguration"
    ]["SrtListener"]
    assert listener == {
        "SourceListenerPort": 7000,
        "SourceAddress": "203.0.113.10",
        "MinimumLatencyMilliseconds": 200,
    }, f"SRT listener settings read back as {listener!r}"
    listed = _until(lambda: _arns_listed(mc, name), lambda arns: arns, ctx, "the endpoint listed")
    assert listed == [arn], f"a name filter on {name!r} lists {listed!r}, expected the one {arn!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
