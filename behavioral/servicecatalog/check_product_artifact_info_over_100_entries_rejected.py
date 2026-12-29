"""product-artifact-info-over-100-entries-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "product-artifact-info-over-100-entries-rejected"
GROUP = "products"
SERVICES = ["servicecatalog"]

_PREFIX = "1 validation error detected: Value '{"
_SUFFIX = ("}' at 'provisioningArtifactParameters.info' failed to satisfy constraint: "
           "Member must have length less than or equal to 100")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProduct refuses a first version whose Info map holds 101 entries, naming every
    entry it was sent in the validation message, in whatever order it lists them.
    """
    sc = ctx.client("servicecatalog")
    name = ctx.unique_name("sim2real-sc-info-")
    info = {f"Entry{n:03d}": "x" for n in range(1, 102)}
    assert len(info) == 101, f"the request map holds {len(info)} entries"

    try:
        made = sc.create_product(
            Name=name, Owner="catalog-admins", ProductType="CLOUD_FORMATION_TEMPLATE",
            IdempotencyToken=uuid.uuid4().hex, Tags=[{"Key": "sim2real", "Value": CHECK}],
            ProvisioningArtifactParameters={
                "Name": "v1", "Type": "CLOUD_FORMATION_TEMPLATE", "Info": info},
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message") or ""
    else:
        pid = made["ProductViewDetail"]["ProductViewSummary"]["ProductId"]
        ctx.on_cleanup(lambda: sc.delete_product(Id=pid))
        raise AssertionError(f"a 101-entry Info map was accepted as product {pid!r}")

    assert code == "ValidationException", f"a 101-entry Info map was refused with {code!r}"
    assert message.startswith(_PREFIX) and message.endswith(_SUFFIX), (
        f"the refusal message is {message!r}")
    listed = message[len(_PREFIX):len(message) - len(_SUFFIX)].split(", ")
    want = [f"{k}={v}" for k, v in info.items()]
    assert sorted(listed) == sorted(want), (
        f"the message lists {len(listed)} entries; missing {sorted(set(want) - set(listed))}, "
        f"unexpected {sorted(set(listed) - set(want))}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
