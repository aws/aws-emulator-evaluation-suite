"""create-app-instance-distinct-tokens-create-distinct-instances."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-app-instance-distinct-tokens-create-distinct-instances"
GROUP = "idempotency"
SERVICES = ["chime-sdk-identity"]

# The Chime SDK identity API is served only in us-east-1 and eu-central-1, so the check pins
# us-east-1 for every target instead of the run's Region.
_API_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _listed(chime, wanted: set, budget_s: float) -> dict:
    """Page ListAppInstances until every ARN in ``wanted`` is seen; return their summaries."""
    deadline = time.monotonic() + budget_s
    while True:
        seen, token = {}, None
        while True:
            kwargs = {"MaxResults": 50}
            if token:
                kwargs["NextToken"] = token
            page = chime.list_app_instances(**kwargs)
            for item in page["AppInstances"]:
                if item["AppInstanceArn"] in wanted:
                    seen[item["AppInstanceArn"]] = item
            token = page.get("NextToken")
            if not token or time.monotonic() > deadline:
                break
        if set(seen) == wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListAppInstances showed {len(seen)} of the {len(wanted)} AppInstances created"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two CreateAppInstance calls with identical parameters but different ClientRequestTokens
    create two distinct AppInstances, each listed, each token still bound to its own instance,
    and deleting one leaves the other readable.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_identity-chime_CreateAppInstance.html
    """
    chime = ctx.client("chime-sdk-identity", region=_API_REGION)
    name = ctx.unique_name("sim2real-chime-twin-")
    metadata = "identical-parameters"
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    first_token, second_token = uuid.uuid4().hex, uuid.uuid4().hex
    arn_shape = (
        rf"arn:aws[a-z-]*:chime:{re.escape(_API_REGION)}:{ctx.account}:app-instance/[0-9a-f-]{{36}}"
    )

    first = chime.create_app_instance(
        Name=name, Metadata=metadata, ClientRequestToken=first_token, Tags=tag_list
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda a=first: chime.delete_app_instance(AppInstanceArn=a),
                             "NotFoundException"))
    second = chime.create_app_instance(
        Name=name, Metadata=metadata, ClientRequestToken=second_token, Tags=tag_list
    )["AppInstanceArn"]
    second_live = [True]
    ctx.on_cleanup(_teardown(
        lambda a=second: second_live[0] and chime.delete_app_instance(AppInstanceArn=a),
        "NotFoundException"))

    for arn in (first, second):
        assert re.fullmatch(arn_shape, arn), f"AppInstanceArn {arn!r} is not of the documented form"
    assert first != second, "a second ClientRequestToken returned the first AppInstance's ARN"

    for arn in (first, second):
        got = chime.describe_app_instance(AppInstanceArn=arn)["AppInstance"]
        assert got["AppInstanceArn"] == arn, f"describe answered for {got['AppInstanceArn']!r}"
        assert (got["Name"], got["Metadata"]) == (name, metadata), (
            f"describe returned Name/Metadata {(got['Name'], got['Metadata'])!r}, "
            f"expected {(name, metadata)!r}"
        )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    summaries = _listed(chime, {first, second}, max(10.0, min(120.0, left - 120.0)))
    for arn, item in summaries.items():
        assert item["Name"] == name, f"ListAppInstances shows Name {item['Name']!r} for one twin"

    replay = chime.create_app_instance(
        Name=name, Metadata=metadata, ClientRequestToken=first_token, Tags=tag_list
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda r=replay: r not in (first, second) and chime.delete_app_instance(AppInstanceArn=r),
        "NotFoundException"))
    assert replay == first, (
        "replaying the first token after a second token was used did not return the first "
        f"AppInstance (same ARN: {replay == first!r}, equals second: {replay == second!r})"
    )

    chime.delete_app_instance(AppInstanceArn=second)
    second_live[0] = False
    deadline = time.monotonic() + max(10.0, min(120.0, left - 120.0))
    while True:  # deletion completes asynchronously; a missing AppInstance reads as forbidden
        try:
            chime.describe_app_instance(AppInstanceArn=second)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ForbiddenException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted twin still describes after the deletion window")
        time.sleep(2)
    code, message = _refusal(lambda: chime.describe_app_instance(AppInstanceArn=second))
    assert (code, message) == (
        "ForbiddenException", "You are not allowed to make this request."
    ), (
        f"describe of the deleted twin answered {(code, message)!r}"
    )

    kept = chime.describe_app_instance(AppInstanceArn=first)["AppInstance"]
    assert (kept["AppInstanceArn"], kept["Name"]) == (first, name), (
        f"deleting one twin changed the other: it now describes as Name {kept['Name']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
