"""lifecycle-expiration-not-after-last-transition-in-one-rule-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-expiration-not-after-last-transition-in-one-rule-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _rule(expire_days: int) -> dict:
    return {
        "Rules": [
            {
                "ID": "archive-then-drop",
                "Status": "Enabled",
                "Filter": {"Prefix": "reports/"},
                "Transitions": [
                    {"Days": 30, "StorageClass": "STANDARD_IA"},
                    {"Days": 90, "StorageClass": "GLACIER"},
                ],
                "Expiration": {"Days": expire_days},
            }
        ]
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A lifecycle rule whose expiration falls on the day of its last transition is refused and
    stores nothing; one day later is its legal neighbour and is stored with both transitions.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lc-order-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    got = _refusal(
        lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration=_rule(90)
        )
    )
    assert got == (
        "InvalidArgument",
        "'Days' in the Expiration action for filter '(prefix=reports/)' must be greater than 'Days' in the Transition action",
    ), f"an expiration on the last transition's day gave {got!r}"

    absent = _refusal(lambda: s3.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert absent == ("NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"), (
        f"after the refused put, GetBucketLifecycleConfiguration answered {absent!r}"
    )

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_rule(91))
    stored = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(stored) == 1, f"expected the one rule stored, got {stored!r}"
    assert stored[0]["Expiration"] == {"Days": 91}, f"stored expiration is {stored[0]['Expiration']!r}"
    days = sorted(t["Days"] for t in stored[0]["Transitions"])
    assert days == [30, 90], f"stored transition days are {days!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
