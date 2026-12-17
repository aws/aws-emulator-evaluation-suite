"""list-configuration-bundles-max-results-out-of-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundles-max-results-out-of-range-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundles pages through to a live bundle at maxResults 1 and 100, holding each
    page to its size, and refuses maxResults 0 and 101 with ValidationException naming the bound.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    # The SDK would refuse 0 locally; the service has to see each out-of-range value.
    raw = ctx.client("bedrock-agentcore-control", config=Config(parameter_validation=False))

    made = acc.create_configuration_bundle(
        bundleName=ctx.unique_name("sim2real_cbpage_"),
        components={"sim2realRouter": {"configuration": {"route": "default"}}},
        commitMessage="page size bounds",
        tags={"sim2real": CHECK},
    )
    bundle_id = made["bundleId"]
    ctx.on_cleanup(
        _teardown(lambda: acc.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException")
    )

    for size in (1, 100):
        sizes, ids = _await_walk(acc, size, bundle_id)
        assert bundle_id in ids, f"walking at maxResults={size} never reached the bundle; saw {len(ids)} bundle(s)"
        assert max(sizes) <= size, f"maxResults={size} returned pages of sizes {sizes!r}"
        assert len(ids) == len(set(ids)), f"walking at maxResults={size} repeated a bundle across pages: {ids!r}"

    for size, bound in ((0, "greater than or equal to 1"), (101, "less than or equal to 100")):
        got = _refusal(lambda s=size: raw.list_configuration_bundles(maxResults=s))
        want = (
            "ValidationException",
            f"1 validation error detected: Value at 'maxResults' failed to satisfy "
            f"constraint: Member must have value {bound}",
        )
        assert got == want, f"maxResults={size} answered {got!r}, expected {want!r}"

    # The legal neighbour of each refused value is still served on the same client.
    edge = raw.list_configuration_bundles(maxResults=100)
    assert len(edge["bundles"]) <= 100, f"maxResults=100 returned {len(edge['bundles'])} bundles"


def _walk(acc, size):
    """Page sizes and bundle ids, in order, of a full walk at ``maxResults=size``."""
    sizes, ids, token = [], [], None
    for _ in range(60):
        kwargs = {"maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_configuration_bundles(**kwargs)
        sizes.append(len(page["bundles"]))
        ids.extend(b["bundleId"] for b in page["bundles"])
        token = page.get("nextToken")
        if not token:
            return sizes, ids
    raise AssertionError(f"maxResults={size} still returned a nextToken after 60 pages")


def _await_walk(acc, size, bundle_id, budget_s=60.0):
    """Walk until ``bundle_id`` is listed (a new bundle may list late) or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        sizes, ids = _walk(acc, size)
        if bundle_id in ids or time.monotonic() > deadline:
            return sizes, ids
        time.sleep(2)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone_codes):
    """A cleanup that runs ``undo`` and raises on any error but the resource's own not-found."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
