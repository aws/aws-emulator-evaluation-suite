"""domains-created-without-a-key-report-one-shared-managed-key."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domains-created-without-a-key-report-one-shared-managed-key"
GROUP = "encryption"
SERVICES = ["codeartifact"]


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_domain(ca, ctx, name: str) -> dict:
    created = ca.create_domain(domain=name, tags=[{"key": "sim2real", "value": CHECK}])["domain"]
    ctx.on_cleanup(_teardown(lambda n=name: ca.delete_domain(domain=n),
                             "ResourceNotFoundException"))
    return created


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain created without encryptionKey reports the ARN of a KMS key in its own account and
    Region on create and on every read, and a second key-less domain reports that very same key.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/security-encryption.html
    """
    ca = ctx.client("codeartifact")
    first_name = ctx.unique_name("sim2real-kd-a").lower()
    second_name = ctx.unique_name("sim2real-kd-b").lower()
    key_shape = re.compile(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )

    first = _new_domain(ca, ctx, first_name)
    first_key = first.get("encryptionKey")
    assert isinstance(first_key, str) and key_shape.fullmatch(first_key), (
        f"CreateDomain without a key returned encryptionKey {first_key!r}; expected a KMS key ARN "
        f"in this account and Region"
    )

    described = ca.describe_domain(domain=first_name)["domain"]
    assert described["encryptionKey"] == first_key, (
        f"DescribeDomain reports encryptionKey {described['encryptionKey']!r}, but CreateDomain "
        f"returned {first_key!r}"
    )

    second = _new_domain(ca, ctx, second_name)
    assert second["encryptionKey"] == first_key, (
        f"a second domain created without a key reports {second['encryptionKey']!r}; the first "
        f"reports {first_key!r}, and key-less domains share the one key the service chose"
    )
    assert second["arn"] != first["arn"], (
        f"two domains with different names share the arn {second['arn']!r}"
    )

    listed = {}
    for page in ca.get_paginator("list_domains").paginate():
        for item in page["domains"]:
            if item["name"] in (first_name, second_name):
                listed[item["name"]] = item.get("encryptionKey")
    assert listed == {first_name: first_key, second_name: first_key}, (
        f"ListDomains reports keys {listed!r} for the two domains; expected both to name the key "
        f"CreateDomain returned"
    )

    # Deleting one domain leaves the other on the same key.
    ca.delete_domain(domain=first_name)
    remaining = ca.describe_domain(domain=second_name)["domain"]
    assert remaining["encryptionKey"] == first_key, (
        f"after the first domain was deleted the second reports {remaining['encryptionKey']!r}, "
        f"expected {first_key!r}"
    )
    try:
        gone = ca.describe_domain(domain=first_name)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"DescribeDomain on the deleted domain succeeded: {gone!r}")
    expected = (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{first_name}' owned by account '{ctx.account}' does not exist.",
    )
    assert got == expected, f"DescribeDomain on the deleted domain gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
