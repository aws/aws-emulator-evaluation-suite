"""access-scope-delete-with-an-analysis-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-scope-delete-with-an-analysis-rejected"
GROUP = "network-access-analyzer"
SERVICES = ["ec2"]

_SCOPE_GONE = "InvalidNetworkInsightsAccessScopeId.NotFound"
_ANALYSIS_GONE = "InvalidNetworkInsightsAccessScopeAnalysisId.NotFound"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Network Access Scope that still has an analysis cannot be deleted and stays intact;
    once that analysis is deleted, the identical delete succeeds and the scope is gone.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-nisdel-")

    gateway_id = ec2.create_internet_gateway(TagSpecifications=_tagged("internet-gateway", label))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway_id), "InvalidInternetGatewayID.NotFound"))

    paths = [{
        "Source": {"ResourceStatement": {"Resources": [gateway_id]}},
        "Destination": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::NetworkInterface"]}},
    }]
    scope_id = ec2.create_network_insights_access_scope(
        ClientToken=ctx.unique_name("sim2real-nisdel-tok-"), MatchPaths=paths,
        TagSpecifications=_tagged("network-insights-access-scope", label),
    )["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope_id), _SCOPE_GONE))

    analysis_id = ec2.start_network_insights_access_scope_analysis(
        NetworkInsightsAccessScopeId=scope_id, ClientToken=ctx.unique_name("sim2real-nisdel-run-"),
        TagSpecifications=_tagged("network-insights-access-scope-analysis", label),
    )["NetworkInsightsAccessScopeAnalysis"]["NetworkInsightsAccessScopeAnalysisId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_access_scope_analysis(NetworkInsightsAccessScopeAnalysisId=analysis_id),
        _ANALYSIS_GONE))

    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))
    done = _until(
        lambda: ec2.describe_network_insights_access_scope_analyses(
            NetworkInsightsAccessScopeAnalysisIds=[analysis_id])["NetworkInsightsAccessScopeAnalyses"][0]["Status"],
        lambda s: s in ("succeeded", "failed"), budget_s=budget, what="the analysis's terminal status",
    )
    assert done == "succeeded", f"the analysis ended {done!r}, expected 'succeeded'"

    got = _refusal(lambda: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope_id))
    want = (
        "NetworkInsightsAccessScopeInUseException",
        f"{scope_id} is in use by at least one analysis [{analysis_id}]. "
        "Delete all the analyses before deleting this accessScope.",
    )
    assert got == want, f"deleting a scope with an analysis answered {got!r}, expected {want!r}"

    listed = ec2.describe_network_insights_access_scopes(
        NetworkInsightsAccessScopeIds=[scope_id])["NetworkInsightsAccessScopes"]
    assert [s["NetworkInsightsAccessScopeId"] for s in listed] == [scope_id], (
        f"the refused delete changed the scope listing: {listed!r}")
    content = ec2.get_network_insights_access_scope_content(
        NetworkInsightsAccessScopeId=scope_id)["NetworkInsightsAccessScopeContent"]
    assert content["MatchPaths"] == paths, f"the refused delete changed the scope's paths: {content!r}"
    kept = ec2.describe_network_insights_access_scope_analyses(
        NetworkInsightsAccessScopeId=scope_id)["NetworkInsightsAccessScopeAnalyses"]
    assert [a["NetworkInsightsAccessScopeAnalysisId"] for a in kept] == [analysis_id], (
        f"the refused delete changed the scope's analyses: {kept!r}")

    ec2.delete_network_insights_access_scope_analysis(NetworkInsightsAccessScopeAnalysisId=analysis_id)
    _until(
        lambda: [a["NetworkInsightsAccessScopeAnalysisId"] for a in ec2.describe_network_insights_access_scope_analyses(
            NetworkInsightsAccessScopeId=scope_id)["NetworkInsightsAccessScopeAnalyses"]],
        lambda ids: ids == [], budget_s=60.0, what="the deleted analysis leaving the scope's list",
    )

    gone = ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=scope_id)
    assert gone["NetworkInsightsAccessScopeId"] == scope_id, f"the second delete answered {gone!r}"
    def _read_deleted():
        try:
            return ("still readable", repr(ec2.get_network_insights_access_scope_content(
                NetworkInsightsAccessScopeId=scope_id)["NetworkInsightsAccessScopeContent"]))
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]

    got = _until(_read_deleted, lambda r: r[0] != "still readable", budget_s=60.0,
                 what="the deleted scope no longer reading")
    assert got == (_SCOPE_GONE, f"{scope_id} does not exist"), f"reading the deleted scope answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
