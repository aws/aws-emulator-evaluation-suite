"""create-omni-slo-rejects-a-period-query-without-the-interval-placeholder."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-omni-slo-rejects-a-period-query-without-the-interval-placeholder"
GROUP = "slos"
SERVICES = ["cloudwatchomni"]

_FIXED_RANGE = "avg(rate(queue_wait_seconds_sum[5m]))"
_PLACEHOLDER = "avg(rate(queue_wait_seconds_sum[$__interval]))"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message) of the error ``fn()`` raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, it succeeded: {answer!r}")


def _sli(expression: str) -> dict:
    return {"periods": {"periodMinutes": 1,
                        "query": {"language": "PROMQL", "expression": expression},
                        "bad": {"comparator": "GTE", "threshold": 2.0}}}


def _prefixed(cwo, space: str, prefix: str) -> list:
    """Names of the space's SLOs starting with ``prefix``, across every page."""
    names, kw = [], {"spaceId": space, "filterCriteria": {"namePrefix": prefix}}
    while True:
        page = cwo.list_omni_slos(**kw)
        names += [i["name"] for i in page["items"]]
        if not page.get("nextToken"):
            return names
        kw["nextToken"] = page["nextToken"]


def _listed_eventually(ctx, read, want: list) -> None:
    """Poll ``read()`` until it returns ``want``, within the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (max(10.0, min(left - 30, 60)) if left is not None else 60)
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted SLO is not listed under its name: {got!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:cloudwatch-domain")
def run(ctx) -> None:
    """A time-slice SLI whose query fixes its own range instead of using $__interval is refused
    and creates nothing; the same SLO with the placeholder is accepted and reads back as sent.
    """
    cwo = ctx.client("cloudwatchomni")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-sloint-role-")
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=doc,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain = cwo.create_domain(name=ctx.unique_name("sim2real-sloint-dom-"),
                               identityProviders=["IAM"])["domain"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_domain(domainId=domain["domainId"]),
                             "ResourceNotFoundException"))
    space = cwo.create_space(name=ctx.unique_name("sim2real-sloint-space-"),
                             domainId=domain["domainId"], dataAccessRoleArn=role["Arn"])["space"]
    space_id = space["spaceId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_space(spaceId=space_id),
                             "ResourceNotFoundException", "AccessDeniedException"))

    name = ctx.unique_name("sim2real-sloint-")
    objective = {"target": 95.0, "timeWindow": {"rolling": {"days": 1}}}
    code, message = _refused(lambda: cwo.create_omni_slo(
        spaceId=space_id, name=name, sli=_sli(_FIXED_RANGE), objective=objective,
        serviceAttributes={"serviceName": "billing-worker"}, tags={"sim2real": CHECK}))
    assert (code, message) == (
        "ValidationException", "sli.periods.query.expression must contain $__interval"
    ), f"a fixed-range period query was answered {code!r}: {message!r}"
    listed = _prefixed(cwo, space_id, name)
    assert listed == [], f"the refused request left SLOs behind: {listed!r}"

    made = cwo.create_omni_slo(
        spaceId=space_id, name=name, sli=_sli(_PLACEHOLDER), objective=objective,
        serviceAttributes={"serviceName": "billing-worker"}, tags={"sim2real": CHECK})["slo"]
    slo_id = made["sloId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_omni_slo(spaceId=space_id, sloId=slo_id)))
    stored = cwo.get_omni_slo(spaceId=space_id, sloId=slo_id)["slo"]
    assert stored["sli"] == _sli(_PLACEHOLDER), f"GetOmniSlo read the SLI as {stored['sli']!r}"
    _listed_eventually(ctx, lambda: _prefixed(cwo, space_id, name), [name])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
