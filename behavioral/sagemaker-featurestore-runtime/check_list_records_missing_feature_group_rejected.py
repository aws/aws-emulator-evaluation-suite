"""list-records-missing-feature-group-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-records-missing-feature-group-rejected"
GROUP = "missing-resource"
SERVICES = ["sagemaker-featurestore-runtime"]

_KEY = "customer_key"
_TIME = "observed_at"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecords on a feature group that does not exist, named by name or by ARN, is refused with a
    400 ValidationError whose message names the group's ARN, while ListRecords on an existing group,
    in both forms, lists the record ingested into its online store.
    """
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    own = _online_group(ctx, sm)
    _until_runtime_serves(fsr, own)

    rid = "cust-0042"
    fsr.put_record(
        FeatureGroupName=own,
        Record=[
            {"FeatureName": _KEY, "ValueAsString": rid},
            {"FeatureName": _TIME, "ValueAsString": f"{time.time():.3f}"},
            {"FeatureName": "tier", "ValueAsString": "gold"},
        ],
    )
    own_arn = sm.describe_feature_group(FeatureGroupName=own)["FeatureGroupArn"]
    arn_shape = rf"arn:aws:sagemaker:{re.escape(ctx.region)}:{ctx.account}:feature-group/{re.escape(own)}"
    assert re.fullmatch(arn_shape, own_arn), f"the group's ARN has an unexpected shape: {own_arn!r}"
    for form in (own, own_arn):
        listed = _poll(lambda f=form: _all_ids(fsr, f), lambda ids: rid in ids, 60.0)
        assert listed == {rid}, f"ListRecords on the existing group via {form!r} gave {sorted(listed)!r}"

    missing = ctx.unique_name("sim2real-fsl-absent-")
    missing_arn = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{missing}"
    for form in (missing, missing_arn):
        status, code, message = _refusal(lambda f=form: fsr.list_records(FeatureGroupName=f))
        assert (status, code) == (400, "ValidationError"), (
            f"ListRecords on a missing group via {form!r} answered {status!r} {code!r}"
        )
        assert message.startswith(
            "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name [arn:"
        ) and message.endswith(f":feature-group/{missing}]."), f"unexpected message via {form!r}: {message!r}"


def _online_group(ctx, sm) -> str:
    name = ctx.unique_name("sim2real-fsl-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName=_KEY,
        EventTimeFeatureName=_TIME,
        FeatureDefinitions=[
            {"FeatureName": _KEY, "FeatureType": "String"},
            {"FeatureName": _TIME, "FeatureType": "Fractional"},
            {"FeatureName": "tier", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Description="sim2real list records refusal",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: sm.delete_feature_group(FeatureGroupName=name), "ResourceNotFound"))
    status = _poll(
        lambda: sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"],
        lambda s: s in ("Created", "CreateFailed"),
        300.0,
    )
    assert status == "Created", f"feature group {name!r} ended in {status!r}"
    return name


def _until_runtime_serves(fsr, name: str) -> None:
    """The runtime answers "isn't in ACTIVE state" for a short while after the group is Created."""
    def serving() -> bool:
        try:
            fsr.list_records(FeatureGroupName=name, MaxResults=1)
            return True
        except ClientError as exc:
            if "isn't in ACTIVE state" not in exc.response["Error"].get("Message", ""):
                raise
            return False

    _poll(serving, bool, 120.0)


def _all_ids(fsr, group: str) -> set:
    ids: set = set()
    kwargs = {"FeatureGroupName": group, "MaxResults": 100}
    while True:
        page = fsr.list_records(**kwargs)
        ids.update(page["RecordIdentifiers"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _refusal(fn):
    """``(http status, code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _poll(read, done, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
