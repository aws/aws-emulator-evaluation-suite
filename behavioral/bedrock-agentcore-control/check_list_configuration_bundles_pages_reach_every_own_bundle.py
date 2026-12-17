"""list-configuration-bundles-pages-reach-every-own-bundle."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundles-pages-reach-every-own-bundle"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")


def _bundle_name(ctx, label: str) -> str:
    raw = ctx.unique_name(f"sim2real_listing_{label}_")
    return "".join(c if c.isalnum() else "_" for c in raw)[:90]


def _drop_bundle(client, bundle_id):
    def undo() -> None:
        try:
            client.delete_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _walk(client, page_size: int):
    """Every summary across all pages of ListConfigurationBundles, and the largest page seen."""
    seen, biggest, token = [], 0, None
    for _ in range(200):
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = client.list_configuration_bundles(**kwargs)
        seen.extend(page["bundles"])
        biggest = max(biggest, len(page["bundles"]))
        token = page.get("nextToken")
        if not token:
            return seen, biggest
    raise AssertionError("ListConfigurationBundles kept returning a nextToken after 200 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking ListConfigurationBundles one item per page reaches each bundle the caller owns once,
    with the name, description and ARN that GetConfigurationBundle reports; a deleted one drops out
    of the listing, and Get and Delete on it answer ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListConfigurationBundles.html
    """
    client = ctx.client("bedrock-agentcore-control")
    owned = {}
    for label in ("alpha", "beta", "gamma"):
        name = _bundle_name(ctx, label)
        made = client.create_configuration_bundle(
            bundleName=name,
            description=f"listing member {label}",
            components={"sim2realListedComponent": {"configuration": {"member": label}}},
            tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_drop_bundle(client, made["bundleId"]))
        assert _BUNDLE_ID.match(made["bundleId"]), (
            f"bundleId does not match the model pattern ({len(made['bundleId'])} chars)"
        )
        owned[made["bundleId"]] = (name, f"listing member {label}", made["bundleArn"])

    summaries, biggest = _walk(client, 1)
    assert biggest <= 1, f"a page asked for one item returned {biggest}"
    mine = [s for s in summaries if s["bundleId"] in owned]
    counts = {bid: sum(1 for s in mine if s["bundleId"] == bid) for bid in owned}
    assert all(n == 1 for n in counts.values()), (
        f"each owned bundle should be listed exactly once across pages, got counts {sorted(counts.values())!r}"
    )

    for summary in mine:
        name, description, arn = owned[summary["bundleId"]]
        got = client.get_configuration_bundle(bundleId=summary["bundleId"])
        assert summary["bundleName"] == name == got["bundleName"], (
            f"listed name {summary['bundleName']!r} vs get {got['bundleName']!r}, expected {name!r}"
        )
        assert summary.get("description") == description == got.get("description"), (
            f"listed description {summary.get('description')!r}, expected {description!r}"
        )
        assert summary["bundleArn"] == arn == got["bundleArn"], "listed ARN differs from the create's"
        expected_arn = (
            f"arn:{client.meta.partition}:bedrock-agentcore:{ctx.region}:{ctx.account}"
            f":configuration-bundle/{summary['bundleId']}"
        )
        assert summary["bundleArn"] == expected_arn, (
            f"listed ARN {summary['bundleArn']!r}, expected {expected_arn!r}"
        )

    gone_id = next(iter(owned))
    client.delete_configuration_bundle(bundleId=gone_id)
    deadline = time.monotonic() + 120
    while True:
        summaries, _ = _walk(client, 50)
        listed = {s["bundleId"] for s in summaries}
        if gone_id not in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("a deleted bundle was still listed 120 s after its delete")
        time.sleep(2)
    survivors = set(owned) - {gone_id}
    assert survivors <= listed, (
        f"{len(survivors - listed)} bundle(s) that were not deleted dropped out of the listing"
    )

    for call in (client.get_configuration_bundle, client.delete_configuration_bundle):
        try:
            call(bundleId=gone_id)
        except ClientError as exc:
            err = exc.response["Error"]
            assert err["Code"] == "ResourceNotFoundException", (
                f"{call.__name__} on a deleted bundle answered {err['Code']!r}"
            )
            assert err.get("Message") == "Configuration bundle not found", (
                f"{call.__name__} on a deleted bundle answered message {err.get('Message')!r}"
            )
        else:
            raise AssertionError(f"{call.__name__} on a deleted bundle succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
