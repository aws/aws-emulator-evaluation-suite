"""list-devices-in-operator-on-single-value-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-devices-in-operator-on-single-value-attribute-rejected"
GROUP = "device-filters"
SERVICES = ["devicefarm"]


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _arns(df, filters: list[dict]) -> set[str]:
    return {
        d["arn"]
        for page in df.get_paginator("list_devices").paginate(filters=filters)
        for d in page["devices"]
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListDevices accepts IN and NOT_IN only on multi-value attributes: MANUFACTURER IN selects
    its devices and NOT_IN the rest, while PLATFORM IN and FORM_FACTOR NOT_IN are refused with
    ArgumentException.

    Reference: https://docs.aws.amazon.com/devicefarm/latest/APIReference/API_ListDevices.html
    """
    df = ctx.client("devicefarm")

    every = {
        d["arn"]: d
        for page in df.get_paginator("list_devices").paginate()
        for d in page["devices"]
    }
    makers = sorted({d["manufacturer"] for d in every.values()})
    assert len(makers) >= 2, f"the device list names manufacturers {makers!r}; need two"
    chosen = makers[:2]

    # Positive control: IN on an attribute that supports it selects exactly its devices.
    in_filter = {"attribute": "MANUFACTURER", "operator": "IN", "values": chosen}
    got = _arns(df, [in_filter])
    want = {a for a, d in every.items() if d["manufacturer"] in chosen}
    assert got == want and got, (
        f"MANUFACTURER IN {chosen!r} selected {len(got)} devices, expected {len(want)}"
    )

    # Positive control for NOT_IN: on the same multi-value attribute it selects the complement.
    not_in_filter = {"attribute": "MANUFACTURER", "operator": "NOT_IN", "values": chosen[:1]}
    rest = _arns(df, [not_in_filter])
    others = {a for a, d in every.items() if d["manufacturer"] != chosen[0]}
    assert rest == others and rest, (
        f"MANUFACTURER NOT_IN {chosen[:1]!r} selected {len(rest)} devices, expected {len(others)}"
    )

    for attribute, operator, values in (
        ("PLATFORM", "IN", ["ANDROID", "IOS"]),
        ("FORM_FACTOR", "NOT_IN", ["TABLET"]),
    ):
        bad = {"attribute": attribute, "operator": operator, "values": values}
        code, message = _refusal(lambda f=bad: df.list_devices(filters=[f]))
        expected_refusal = (
            "ArgumentException",
            f"The operator {operator} is not valid for the attribute {attribute}",
        )
        assert (code, message) == expected_refusal, (
            f"{attribute} {operator} gave {(code, message)!r}"
        )

    # The legal neighbour of the refused PLATFORM filter: EQUALS on one value.
    eq = {"attribute": "PLATFORM", "operator": "EQUALS", "values": ["ANDROID"]}
    android = _arns(df, [eq])
    expected = {a for a, d in every.items() if d["platform"] == "ANDROID"}
    assert android == expected and android, (
        f"PLATFORM EQUALS ANDROID selected {len(android)} devices, expected {len(expected)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
