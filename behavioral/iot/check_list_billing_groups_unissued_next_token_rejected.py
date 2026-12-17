"""list-billing-groups-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-billing-groups-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iot"]


def _drop_billing_group(iot, name: str):
    def undo() -> None:
        try:
            iot.delete_billing_group(billingGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refused(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected ListBillingGroups to refuse the token, it returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBillingGroups refuses a nextToken it never issued, while the token it did issue for the
    same prefix query resumes the listing at the next page.
    """
    iot = ctx.client("iot")
    prefix = ctx.unique_name("sim2real-bgtok-")
    names = [f"{prefix}-{s}" for s in ("a", "b")]
    for name in names:
        iot.create_billing_group(
            billingGroupName=name,
            tags=[{"Key": "sim2real", "Value": "billing-group-token"}],
        )
        ctx.on_cleanup(_drop_billing_group(iot, name))

    deadline = time.monotonic() + 60
    while True:
        first = iot.list_billing_groups(namePrefixFilter=prefix, maxResults=1)
        if first.get("nextToken") or time.monotonic() > deadline:
            break
        time.sleep(2)
    issued = first.get("nextToken")
    assert issued, f"a one-item page of two groups carried no nextToken: {first['billingGroups']!r}"
    second = iot.list_billing_groups(namePrefixFilter=prefix, maxResults=1, nextToken=issued)
    seen = [g["groupName"] for g in first["billingGroups"] + second["billingGroups"]]
    assert sorted(seen) == sorted(names), f"the issued token's two pages hold {seen!r}, expected {names!r}"

    forged = base64.b64encode(json.dumps({"offset": prefix}).encode()).decode()
    got = _refused(lambda: iot.list_billing_groups(
        namePrefixFilter=prefix, maxResults=1, nextToken=forged))
    expected = ("InvalidRequestException", "Invalid NextToken")
    assert got == expected, f"an unissued nextToken gave {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
