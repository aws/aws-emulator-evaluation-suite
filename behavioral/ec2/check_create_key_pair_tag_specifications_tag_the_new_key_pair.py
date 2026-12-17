"""create-key-pair-tag-specifications-tag-the-new-key-pair."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-pair-tag-specifications-tag-the-new-key-pair"
GROUP = "tagging"
SERVICES = ["ec2"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok(value)``; raise quoting the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(2)


def _drop_key(ec2, **ident):
    def undo() -> None:
        try:
            ec2.delete_key_pair(**ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidKeyPair.NotFound":
                raise

    return undo


def _as_set(tag_list) -> set:
    return {(t["Key"], t["Value"]) for t in tag_list}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Tags passed to CreateKeyPair as a key-pair TagSpecification land on the new key pair, as
    DescribeKeyPairs, DescribeTags and a tag filter all show; a non-key-pair resource type is
    refused with InvalidParameterValue and creates nothing.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-kptag-")
    marker = ctx.unique_name("m-")
    wanted = {("sim2real", "kp-tag-on-create"), ("purpose", marker), ("blank", "")}

    created = ec2.create_key_pair(
        KeyName=name,
        TagSpecifications=[{"ResourceType": "key-pair",
                            "Tags": [{"Key": k, "Value": v} for k, v in sorted(wanted)]}],
    )
    key_id = created["KeyPairId"]
    ctx.on_cleanup(_drop_key(ec2, KeyPairId=key_id))
    assert re.fullmatch(r"key-[0-9a-f]{17}", key_id), f"KeyPairId has an unexpected shape: {key_id!r}"
    echoed = _as_set(created.get("Tags", []))
    assert echoed == wanted, f"CreateKeyPair echoed tags {sorted(echoed)!r}, sent {sorted(wanted)!r}"

    described = _until(
        lambda: _as_set(ec2.describe_key_pairs(KeyPairIds=[key_id])["KeyPairs"][0].get("Tags", [])),
        lambda got: got == wanted,
        "DescribeKeyPairs tags of the new key pair",
    )
    assert described == wanted, f"DescribeKeyPairs tags {sorted(described)!r}"

    def _tag_rows():
        rows = []
        for page in ec2.get_paginator("describe_tags").paginate(
            Filters=[{"Name": "resource-id", "Values": [key_id]}]
        ):
            rows.extend(page["Tags"])
        return rows

    rows = _until(_tag_rows, lambda got: len(got) == len(wanted), "DescribeTags rows for the key pair")
    kinds = {r["ResourceType"] for r in rows}
    assert kinds == {"key-pair"}, f"DescribeTags reported resource types {sorted(kinds)!r}"
    assert {(r["Key"], r["Value"]) for r in rows} == wanted, f"DescribeTags rows {rows!r}"

    by_tag = _until(
        lambda: [k["KeyPairId"] for k in ec2.describe_key_pairs(
            Filters=[{"Name": "tag:purpose", "Values": [marker]}])["KeyPairs"]],
        lambda got: bool(got),
        "DescribeKeyPairs filtered on the purpose tag",
    )
    assert by_tag == [key_id], f"the tag filter matched {by_tag!r}, expected only the new key pair"

    other = ctx.unique_name("sim2real-kptag-bad-")
    ctx.on_cleanup(_drop_key(ec2, KeyName=other))
    wrong_type = "instance"
    got = _refusal(lambda: ec2.create_key_pair(
        KeyName=other,
        TagSpecifications=[{"ResourceType": wrong_type, "Tags": [{"Key": "sim2real", "Value": "x"}]}],
    ))
    want = ("InvalidParameterValue",
            f"'{wrong_type}' is not a valid taggable resource type for this operation.")
    assert got == want, f"a {wrong_type!r} tag specification on CreateKeyPair gave {got!r}"
    absent = _refusal(lambda: ec2.describe_key_pairs(KeyNames=[other]))
    assert absent == ("InvalidKeyPair.NotFound", f"The key pair '{other}' does not exist"), (
        f"the refused create left a key pair behind: {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
