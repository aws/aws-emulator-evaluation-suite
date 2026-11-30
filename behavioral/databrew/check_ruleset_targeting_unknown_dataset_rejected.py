"""ruleset-targeting-unknown-dataset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ruleset-targeting-unknown-dataset-rejected"
GROUP = "rulesets"
SERVICES = ["databrew"]

ROWS = "order_id,amount\n1001,25\n1002,40\n"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRuleset whose TargetArn names a dataset that was never created is refused and leaves
    no ruleset behind, while the same rules aimed at a real dataset are stored, updated, listed
    under that dataset and, once deleted, read and updated only as not found.

    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_CreateRuleset.html
    """
    s3 = ctx.client("s3")
    brew = ctx.client("databrew")
    label = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-behav-brewrs-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_remove(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="orders/orders.csv", Body=ROWS.encode())

    dataset = ctx.unique_name("sim2real-behav-brewrs-ds-")
    brew.create_dataset(
        Name=dataset,
        Format="CSV",
        FormatOptions={"Csv": {"Delimiter": ",", "HeaderRow": True}},
        Input={"S3InputDefinition": {"Bucket": bucket, "Key": "orders/orders.csv"}},
        Tags=label,
    )
    ctx.on_cleanup(
        _teardown(lambda: brew.delete_dataset(Name=dataset), "ResourceNotFoundException")
    )
    real_arn = f"arn:aws:databrew:{ctx.region}:{ctx.account}:dataset/{dataset}"
    ghost = ctx.unique_name("sim2real-behav-brewrs-ghost-")
    ghost_arn = f"arn:aws:databrew:{ctx.region}:{ctx.account}:dataset/{ghost}"
    rules = [{
        "Name": "amount-positive",
        "CheckExpression": ":col1 > :val1",
        "SubstitutionMap": {":col1": "`amount`", ":val1": "0"},
    }]

    refused_name = ctx.unique_name("sim2real-behav-brewrs-bad-")
    ctx.on_cleanup(
        _teardown(lambda: brew.delete_ruleset(Name=refused_name), "ResourceNotFoundException")
    )
    code, message = _refusal(lambda: brew.create_ruleset(
        Name=refused_name, TargetArn=ghost_arn, Rules=rules, Tags=label))
    assert code == "ResourceNotFoundException", (
        f"CreateRuleset on an absent dataset answered code {code!r}"
    )
    assert (
        message.startswith("Dataset ") and message.endswith(" was not found") and ghost in message
    ), f"CreateRuleset on an absent dataset answered {message!r}"
    code, message = _refusal(lambda: brew.describe_ruleset(Name=refused_name))
    assert code == "ResourceNotFoundException", (
        f"DescribeRuleset on the refused name answered code {code!r}"
    )
    assert (
        message.startswith("Ruleset ")
        and message.endswith(" wasn't found")
        and refused_name in message
    ), f"DescribeRuleset on the refused name answered {message!r}"

    name = ctx.unique_name("sim2real-behav-brewrs-ok-")
    brew.create_ruleset(Name=name, TargetArn=real_arn, Rules=rules, Tags=label)
    ctx.on_cleanup(_teardown(lambda: brew.delete_ruleset(Name=name), "ResourceNotFoundException"))
    stored = brew.describe_ruleset(Name=name)
    assert stored["TargetArn"] == real_arn, f"TargetArn read back {stored.get('TargetArn')!r}"
    assert [r["CheckExpression"] for r in stored["Rules"]] == [":col1 > :val1"], (
        f"stored rules {stored['Rules']!r}"
    )

    brew.update_ruleset(Name=name, Rules=[dict(rules[0], SubstitutionMap={
        ":col1": "`amount`", ":val1": "10"})])
    updated = brew.describe_ruleset(Name=name)["Rules"]
    assert updated[0]["SubstitutionMap"][":val1"] == "10", f"after update rules were {updated!r}"

    listed = [r["Name"] for page in brew.get_paginator("list_rulesets").paginate(TargetArn=real_arn)
              for r in page.get("Rulesets", [])]
    assert listed == [name], f"rulesets listed for the dataset were {listed!r}, want only {name!r}"

    brew.delete_ruleset(Name=name)
    code, message = _refusal(lambda: brew.describe_ruleset(Name=name))
    assert code == "ResourceNotFoundException", (
        f"DescribeRuleset after delete answered code {code!r}"
    )
    assert (
        message.startswith("Ruleset ") and message.endswith(" wasn't found") and name in message
    ), f"DescribeRuleset after delete answered {message!r}"
    code, message = _refusal(lambda: brew.update_ruleset(Name=name, Rules=rules))
    assert code == "ResourceNotFoundException", (
        f"UpdateRuleset after delete answered code {code!r}"
    )
    assert (
        message.startswith("Ruleset ") and message.endswith(" wasn't found") and name in message
    ), f"UpdateRuleset after delete answered {message!r}"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
    raise AssertionError("the call succeeded where AWS refuses it")


def _empty_and_remove(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
