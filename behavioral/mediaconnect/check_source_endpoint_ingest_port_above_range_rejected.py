"""source-endpoint-ingest-port-above-range-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'source-endpoint-ingest-port-above-range-rejected'
GROUP = 'source-endpoints'
SERVICES = ['mediaconnect']

_TOP_PORT = 30000
_SOURCE_ENDPOINT_ARN = re.compile(
    r"arn:aws[a-z-]*:mediaconnect:[a-z0-9-]+:\d{12}:sourceEndpoint:(?P<id>[a-z0-9]{12})"
)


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


def _refusal(fn, on_accept) -> tuple[str, str]:
    """The (code, message) ``fn`` raises. An unexpected success hands its result to
    ``on_accept`` (so what it made is cleaned up) and raises, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_accept(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rtp(name: str, port: int) -> dict:
    return {
        "Standard": {
            "Name": name,
            "SourceNetworkingConfiguration": {
                "Public": {"SourceAllowRules": [{"Cidr": "192.0.2.0/24"}]}
            },
            "ProtocolConfiguration": {
                "Rtp": {"DestinationIngestPort": port, "ForwardErrorCorrectionState": "ENABLED"}
            },
        }
    }


def _names_listed(mc, stem: str) -> list[str]:
    """Names of every source endpoint whose name contains ``stem``, across all pages."""
    names, token = [], None
    while True:
        kwargs = {"Filters": [{"NameContains": [stem]}]}
        if token:
            kwargs["NextToken"] = token
        page = mc.list_source_endpoints(**kwargs)
        names.extend(row["Name"] for row in page["SourceEndpoints"])
        token = page.get("NextToken")
        if not token:
            return names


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An RTP source endpoint's destination ingest port is bounded at 30000: one past the bound
    is refused and registers nothing, while the bound itself registers and reads back.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/API_RegisterSourceEndpoint.html
    """
    mc = ctx.client("mediaconnect")
    stem = ctx.unique_name("sim2real-behav-srcport-")
    refused_name = f"{stem}-over"
    allowed_name = f"{stem}-top"

    made = mc.register_source_endpoint(
        Configuration=_rtp(allowed_name, _TOP_PORT), Tags={"sim2real": CHECK}
    )["SourceEndpoint"]
    arn = made["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _deregister_and_wait(mc, ctx, a), "NotFoundException"))
    shape = _SOURCE_ENDPOINT_ARN.fullmatch(arn)
    assert shape, f"the endpoint at the bound was registered with an ARN of shape {arn!r}"
    assert shape["id"] == made["Id"], (
        f"the registered id {made['Id']!r} differs from the id its ARN ends in"
    )
    rtp = mc.get_source_endpoint(Arn=arn)["SourceEndpoint"]["Configuration"]["Standard"][
        "ProtocolConfiguration"
    ]["Rtp"]
    assert rtp == {"DestinationIngestPort": _TOP_PORT, "ForwardErrorCorrectionState": "ENABLED"}, (
        f"the endpoint at the bound read back RTP settings {rtp!r}"
    )
    _until(lambda: _names_listed(mc, stem), lambda names: allowed_name in names, ctx,
           "the endpoint at the bound in the listing")

    code, msg = _refusal(
        lambda: mc.register_source_endpoint(
            Configuration=_rtp(refused_name, _TOP_PORT + 1), Tags={"sim2real": CHECK}
        ),
        lambda out: ctx.on_cleanup(
            _teardown(
                lambda a=out["SourceEndpoint"]["Arn"]: _deregister_and_wait(mc, ctx, a),
                "NotFoundException",
            )
        ),
    )
    expected = f"Validation failed:\nDestinationIngestPort must be between 3000 and {_TOP_PORT}."
    assert (code, msg) == ("BadRequestException", expected), (
        f"port {_TOP_PORT + 1} was refused with {code!r}: {msg!r}"
    )
    names = sorted(_names_listed(mc, stem))
    assert names == [allowed_name], (
        f"listing under {stem!r} holds {names!r}; the refused {refused_name!r} must not register"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
