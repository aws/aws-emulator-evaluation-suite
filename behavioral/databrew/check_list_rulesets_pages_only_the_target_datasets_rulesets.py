"""list-rulesets-pages-only-the-target-datasets-rulesets."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rulesets-pages-only-the-target-datasets-rulesets"
GROUP = "pagination"
SERVICES = ["databrew"]

_RULE = {
    "Name": "qty-at-least-one",
    "CheckExpression": ":c1 >= :v1",
    "SubstitutionMap": {":c1": "`qty`", ":v1": "1"},
}


def _cleanup(call, *missing: str):
    """Teardown that raises on anything but the resource's own not-found codes."""

    def _do() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _do


def _drop_bucket(s3, bucket: str) -> None:
    objs = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for o in objs:
        s3.delete_object(Bucket=bucket, Key=o["Key"])
    s3.delete_bucket(Bucket=bucket)


def _walk(db, target: str, size: int) -> tuple[list, list]:
    """Rulesets for ``target`` across every page of ``size``, plus each page's length."""
    items, lengths, token = [], [], None
    for _ in range(30):
        kwargs = {"TargetArn": target, "MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        page = db.list_rulesets(**kwargs)
        lengths.append(len(page["Rulesets"]))
        items.extend(page["Rulesets"])
        token = page.get("NextToken")
        if not token:
            return items, lengths
    raise AssertionError(f"ListRulesets for one dataset kept paging past 30 pages of {size}")


def _refusal(fn) -> tuple[str, str]:
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {answer!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """ListRulesets filtered by TargetArn and paged one at a time returns exactly that dataset's
    rulesets once each, never another dataset's; once that dataset is deleted the same filter is
    refused with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_ListRulesets.html
    """
    s3 = ctx.client("s3")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-dbrs-").lower()
    cfg = {"Bucket": bucket}
    # S3 refuses a us-east-1 LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        cfg["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**cfg)
    ctx.on_cleanup(_cleanup(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="stock/levels.csv", Body=b"sku,qty\na1,4\nb2,0\n")

    arns = {}
    for role in ("main", "other"):
        ds = ctx.unique_name(f"sim2real-dbrs-{role}-")
        db.create_dataset(
            Name=ds, Format="CSV",
            FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
            Input={"S3InputDefinition": {"Bucket": bucket, "Key": "stock/levels.csv"}},
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_cleanup(lambda n=ds: db.delete_dataset(Name=n),
                                "ResourceNotFoundException"))
        arn = db.describe_dataset(Name=ds)["ResourceArn"]
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:databrew:{re.escape(ctx.region)}:{ctx.account}:dataset/{re.escape(ds)}",
            arn), f"dataset ResourceArn has an unexpected form: {arn!r}"
        arns[role] = (ds, arn)

    main_sets = set()
    for i in range(3):
        rs = ctx.unique_name(f"sim2real-dbrs-main{i}-")
        db.create_ruleset(Name=rs, TargetArn=arns["main"][1], Rules=[_RULE],
                          Tags={"sim2real": CHECK})
        ctx.on_cleanup(_cleanup(lambda n=rs: db.delete_ruleset(Name=n),
                                "ResourceNotFoundException"))
        main_sets.add(rs)
    stray = ctx.unique_name("sim2real-dbrs-stray-")
    db.create_ruleset(Name=stray, TargetArn=arns["other"][1], Rules=[_RULE],
                      Tags={"sim2real": CHECK})
    ctx.on_cleanup(_cleanup(lambda: db.delete_ruleset(Name=stray), "ResourceNotFoundException"))

    paged, lengths = _walk(db, arns["main"][1], 1)
    assert max(lengths) <= 1, f"a MaxResults=1 page held more than one ruleset: {lengths!r}"
    names = [r["Name"] for r in paged]
    assert sorted(names) == sorted(main_sets), (
        f"paged ListRulesets for the dataset gave {len(names)} entries ({len(set(names))} "
        f"distinct, stray included: {stray in names}), expected its 3 rulesets once each")
    for r in paged:
        assert r["TargetArn"] == arns["main"][1], f"a listed ruleset targets {r['TargetArn']!r}"
        assert r["RuleCount"] == 1, f"a listed ruleset reports RuleCount {r.get('RuleCount')!r}"

    whole, _ = _walk(db, arns["main"][1], 100)
    assert sorted(r["Name"] for r in whole) == sorted(main_sets), (
        f"unpaged ListRulesets for the dataset gave {sorted(r['Name'] for r in whole)!r}")

    other, _ = _walk(db, arns["other"][1], 1)
    assert [r["Name"] for r in other] == [stray], (
        f"the second dataset lists {len(other)} rulesets, expected only its own one")

    db.delete_ruleset(Name=stray)
    db.delete_dataset(Name=arns["other"][0])
    got = _refusal(lambda: db.list_rulesets(TargetArn=arns["other"][1], MaxResults=1))
    assert got == ("ResourceNotFoundException", f"Dataset {arns['other'][0]} was not found"), (
        f"ListRulesets filtered by a deleted dataset gave {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
