"""create-index-name-at-255-accepted-and-256-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-index-name-at-255-accepted-and-256-refused"
GROUP = "index"
SERVICES = ["opensearch"]

_MAPPING = {"mappings": {"properties": {"headline": {"type": "text"}}}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _newest_opensearch_version(osc) -> str:
    """The highest OpenSearch_<major>.<minor> engine the Region offers."""
    found = []
    token = None
    for _page in range(10):
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = osc.list_versions(**kwargs)
        found.extend(v for v in page.get("Versions", []) if v.startswith("OpenSearch_"))
        token = page.get("NextToken")
        if not token:
            break
    assert found, "ListVersions offered no OpenSearch_ engine version"
    return max(found, key=lambda v: tuple(int(p) for p in v.split("_", 1)[1].split(".")))


def _await_active(ctx, osc, domain: str) -> None:
    """Poll DescribeDomain until the domain is created and no longer processing."""
    left = ctx.time_left()
    budget_s = 1500.0 if left is None else max(60.0, left - 240.0)
    deadline = time.monotonic() + budget_s
    status = {}
    while time.monotonic() < deadline:
        status = osc.describe_domain(DomainName=domain)["DomainStatus"]
        if status.get("Created") is True and status.get("Processing") is False:
            return
        time.sleep(2)
    raise AssertionError(
        f"domain never finished processing within {budget_s:.0f}s: "
        f"Created={status.get('Created')!r} Processing={status.get('Processing')!r}"
    )


def _create_index(osc, domain: str, name: str) -> dict:
    """CreateIndex, waiting out the documented not-yet-available answer right after activation."""
    for attempt in range(8):
        try:
            return osc.create_index(DomainName=domain, IndexName=name, IndexSchema=_MAPPING)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyFailureException" or attempt == 7:
                raise
            time.sleep(min(30, 2 ** (attempt + 1)))
    raise AssertionError("unreachable")


def _field_type(schema, field: str):
    """The mapped type of ``field`` anywhere under a ``properties`` object of ``schema``."""
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict) and isinstance(props.get(field), dict):
            return props[field].get("type")
        for value in schema.values():
            found = _field_type(value, field)
            if found is not None:
                return found
    return None


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateIndex on a live domain creates an index whose name is exactly 255 characters and
    GetIndex reads it back, while a 256-character name is refused with ValidationException.
    """
    osc = ctx.client("opensearch")
    domain = ctx.unique_name("sim2real-ix-")[:28].rstrip("-")
    assert 3 <= len(domain) <= 28, f"domain name has length {len(domain)}"

    osc.create_domain(
        DomainName=domain,
        EngineVersion=_newest_opensearch_version(osc),
        ClusterConfig={
            "InstanceType": "t3.small.search",
            "InstanceCount": 1,
            "DedicatedMasterEnabled": False,
            "ZoneAwarenessEnabled": False,
        },
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: osc.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    _await_active(ctx, osc, domain)

    at_limit = "l" + "x" * 254
    over_limit = "l" + "x" * 255
    assert (len(at_limit), len(over_limit)) == (255, 256)

    created = _create_index(osc, domain, at_limit)
    ctx.on_cleanup(
        _teardown(
            lambda: osc.delete_index(DomainName=domain, IndexName=at_limit),
            "ResourceNotFoundException",
        )
    )
    assert created.get("Status") == "CREATED", f"CreateIndex at 255 characters returned {created!r}"

    read = osc.get_index(DomainName=domain, IndexName=at_limit)
    assert _field_type(read.get("IndexSchema"), "headline") == "text", (
        f"GetIndex of the 255-character index returned schema {read.get('IndexSchema')!r}"
    )

    code, message = _refusal(lambda: osc.create_index(
        DomainName=domain, IndexName=over_limit, IndexSchema=_MAPPING
    ))
    assert code == "ValidationException", f"a 256-character IndexName was refused with {code!r}"
    expected = (
        f"1 validation error detected: Value '{over_limit}' at 'indexName' failed to satisfy "
        "constraint: Member must have length less than or equal to 255"
    )
    assert message == expected, f"256-character IndexName refusal message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
