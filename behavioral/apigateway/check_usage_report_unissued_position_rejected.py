"""usage-report-unissued-position-rejected."""
from __future__ import annotations

import datetime
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-report-unissued-position-rejected"
GROUP = "usage-plans"
SERVICES = ["apigateway"]

_QUOTA = 1000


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


def _tls(ctx):
    """An SSL context honouring the target's trust setting."""
    verify = ctx.http_verify
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, url: str, api_key: str) -> tuple:
    """(status, body text) of one GET to the stage with the key in x-api-key."""
    req = urllib.request.Request(url, method="GET", headers={"x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _admit_once(ctx, url: str, api_key: str, label: str) -> None:
    """Send GETs until the stage admits one with this key; a 403 means the key's plan link is not
    yet effective at the edge, and it consumes no quota."""
    seen = []
    for _ in range(25):
        status, text = _get(ctx, url, api_key)
        seen.append(status)
        if status == 200:
            return
        assert status == 403 and json.loads(text) == {"message": "Forbidden"}, (
            f"key {label!r}: expected 200 or the not-yet-effective 403 Forbidden, got {seen!r} "
            f"with body {text!r}"
        )
        left = ctx.time_left()
        assert left is None or left > 60, f"key {label!r} was never admitted; statuses {seen!r}"
        time.sleep(min(2.0 * len(seen), 8.0))
    raise AssertionError(f"key {label!r} was never admitted by the stage; statuses {seen!r}")


def _one_day(days) -> bool:
    """One daily entry of [used, remaining] that sums to the plan's quota."""
    return (isinstance(days, list) and len(days) == 1 and len(days[0]) == 2
            and days[0][0] >= 0 and days[0][0] + days[0][1] == _QUOTA)


def _delete_plan(ag, plan_id: str, stage_ref: str) -> None:
    """A usage plan is deleted only once no API stage is attached to it."""
    ag.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": stage_ref}])
    ag.delete_usage_plan(usagePlanId=plan_id)


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the usage report to be refused, but it returned {result!r}")


def _labels(values: dict, own: dict) -> list:
    """Name each usage entry by the key label it belongs to, without echoing a key identifier."""
    return sorted(own.get(k, f"<unrecognised key of length {len(k)}>") for k in values)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control",
      "plane:data")
def run(ctx) -> None:
    """A usage report refuses a position it never issued with BadRequestException, and the
    position a limit=1 page did issue still returns the plan's other key; each page's entry reads
    one day that sums to the quota.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-usage-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                  authorizationType="NONE", apiKeyRequired=True)
    ag.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": "{}"})
    ag.create_deployment(restApiId=api_id, stageName="v1")

    plan_id = ag.create_usage_plan(
        name=ctx.unique_name("sim2real-behav-usage-plan-"),
        apiStages=[{"apiId": api_id, "stage": "v1"}],
        quota={"limit": _QUOTA, "period": "DAY"},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: _delete_plan(ag, plan_id, f"{api_id}:v1"), "NotFoundException"))

    own, values = {}, {}
    for label in ("first", "second"):
        key = ag.create_api_key(name=ctx.unique_name(f"sim2real-behav-usage-{label}-"),
                                enabled=True, tags={"sim2real": CHECK})
        key_id = key["id"]
        ctx.on_cleanup(_teardown(lambda k=key_id: ag.delete_api_key(apiKey=k), "NotFoundException"))
        ag.create_usage_plan_key(usagePlanId=plan_id, keyId=key_id, keyType="API_KEY")
        ctx.on_cleanup(_teardown(
            lambda k=key_id: ag.delete_usage_plan_key(usagePlanId=plan_id, keyId=k),
            "NotFoundException",
        ))
        own[key_id], values[label] = label, key["value"]

    url = ctx.api_url(api_id, "v1")
    day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    for label in ("first", "second"):
        _admit_once(ctx, url, values[label], label)

    # A key enters the usage report asynchronously once it has served a request: poll until both
    # keys are listed with today's entry. The used count is reported later still, so only
    # used + remaining is graded.
    whole = {}
    for attempt in range(40):
        whole = ag.get_usage(usagePlanId=plan_id, startDate=day, endDate=day)
        items = whole.get("items", {})
        if set(items) == set(own) and all(_one_day(d) for d in items.values()):
            break
        left = ctx.time_left()
        assert left is None or left > 45, (
            f"usage never listed both keys; last report "
            f"{ {own.get(k, '<other>'): v for k, v in items.items()}!r}"
        )
        time.sleep(min(2.0 + attempt, 6.0))
    got = {own.get(k, "<other>"): v for k, v in whole.get("items", {}).items()}
    assert set(whole.get("items", {})) == set(own), f"the report should list both keys, got {got!r}"
    assert all(_one_day(d) for d in whole["items"].values()), (
        f"each key should read one day of [used, remaining] summing to {_QUOTA}, got {got!r}"
    )
    assert "position" not in whole, "an unpaged report of two keys carried a position"

    first = ag.get_usage(usagePlanId=plan_id, startDate=day, endDate=day, limit=1)
    first_labels = _labels(first.get("items", {}), own)
    assert len(first_labels) == 1 and first_labels[0] in ("first", "second"), (
        f"a limit=1 page should hold exactly one of the plan's keys, got {first_labels!r}"
    )
    position = first.get("position")
    assert isinstance(position, str) and position, (
        f"a full limit=1 page of two keys should carry a position, got {position!r}"
    )
    assert first.get("usagePlanId") == plan_id, "the first page should name its own usage plan"

    code, message = _error(lambda: ag.get_usage(
        usagePlanId=plan_id, startDate=day, endDate=day, limit=1, position="notavalidposition"))
    assert code == "BadRequestException", f"an unissued position gave {code!r}: {message!r}"
    assert message == "Invalid position parameter", f"unexpected message for it: {message!r}"

    second = ag.get_usage(usagePlanId=plan_id, startDate=day, endDate=day, limit=1,
                          position=position)
    second_labels = _labels(second.get("items", {}), own)
    assert sorted(first_labels + second_labels) == ["first", "second"], (
        f"the issued position should still return the other key, got {first_labels!r} then "
        f"{second_labels!r}"
    )
    for page in (first, second):
        for key_id, days in page["items"].items():
            assert _one_day(days), (
                f"a paged entry for key {own[key_id]!r} should read one day of [used, "
                f"remaining] summing to {_QUOTA}, got {days!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
