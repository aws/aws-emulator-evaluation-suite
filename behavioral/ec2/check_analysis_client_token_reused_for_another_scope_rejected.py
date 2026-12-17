"""analysis-client-token-reused-for-another-scope-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analysis-client-token-reused-for-another-scope-rejected"
GROUP = "network-access-analyzer"
SERVICES = ["ec2"]


def _cleanup(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _poll(read, stop, *, budget_s: float, what: str):
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if stop(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replaying a StartNetworkInsightsAccessScopeAnalysis client token for the same scope returns
    the original analysis; the same token for another scope is refused and starts nothing there.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-nistok-")
    gateway_id = ec2.create_internet_gateway(TagSpecifications=_spec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway_id), "InvalidInternetGatewayID.NotFound"))

    scopes = []
    for side in ("first", "second"):
        sid = ec2.create_network_insights_access_scope(
            ClientToken=ctx.unique_name(f"sim2real-nistok-{side}-"),
            MatchPaths=[{
                "Source": {"ResourceStatement": {"Resources": [gateway_id]}},
                "Destination": {"ResourceStatement": {"ResourceTypes": ["AWS::EC2::NetworkInterface"]}},
            }],
            TagSpecifications=_spec("network-insights-access-scope", f"{name}-{side}"),
        )["NetworkInsightsAccessScope"]["NetworkInsightsAccessScopeId"]
        ctx.on_cleanup(_cleanup(
            lambda s=sid: ec2.delete_network_insights_access_scope(NetworkInsightsAccessScopeId=s),
            "InvalidNetworkInsightsAccessScopeId.NotFound"))
        scopes.append(sid)
    first_scope, second_scope = scopes

    def _start(scope_id: str, token: str) -> str:
        aid = ec2.start_network_insights_access_scope_analysis(
            NetworkInsightsAccessScopeId=scope_id, ClientToken=token,
        )["NetworkInsightsAccessScopeAnalysis"]["NetworkInsightsAccessScopeAnalysisId"]
        ctx.on_cleanup(_cleanup(
            lambda a=aid: ec2.delete_network_insights_access_scope_analysis(NetworkInsightsAccessScopeAnalysisId=a),
            "InvalidNetworkInsightsAccessScopeAnalysisId.NotFound"))
        return aid

    def _analyses(scope_id: str) -> list:
        return sorted(a["NetworkInsightsAccessScopeAnalysisId"] for a in ec2.describe_network_insights_access_scope_analyses(
            NetworkInsightsAccessScopeId=scope_id)["NetworkInsightsAccessScopeAnalyses"])

    token = ctx.unique_name("sim2real-nistok-run-")
    original = _start(first_scope, token)
    replay = _start(first_scope, token)
    assert replay == original, "replaying the client token for the same scope started a second analysis"

    got = _refused(lambda: ec2.start_network_insights_access_scope_analysis(
        NetworkInsightsAccessScopeId=second_scope, ClientToken=token))
    want = ("IdempotentParameterMismatch",
            "The request has the same client token as a previous request, but the request parameters are not the same.")
    assert got == want, f"reusing the client token for another scope answered {got!r}, expected {want!r}"

    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))
    _poll(lambda: [a["Status"] for a in ec2.describe_network_insights_access_scope_analyses(
        NetworkInsightsAccessScopeAnalysisIds=[original])["NetworkInsightsAccessScopeAnalyses"]],
        lambda s: s == ["succeeded"], budget_s=budget, what="the original analysis succeeding")
    on_first = _analyses(first_scope)
    assert on_first == [original], f"the first scope holds {len(on_first)} analyses after the replay, expected 1"
    on_second = _analyses(second_scope)
    assert on_second == [], f"the refused start left {len(on_second)} analyses on the second scope"

    control = _start(second_scope, ctx.unique_name("sim2real-nistok-fresh-"))
    assert control != original, "a fresh client token for the second scope returned the first scope's analysis"
    _poll(lambda: [a["Status"] for a in ec2.describe_network_insights_access_scope_analyses(
        NetworkInsightsAccessScopeAnalysisIds=[control])["NetworkInsightsAccessScopeAnalyses"]],
        lambda s: s == ["succeeded"], budget_s=budget, what="the fresh-token analysis succeeding")
    on_second = _analyses(second_scope)
    assert on_second == [control], f"the second scope holds {len(on_second)} analyses, expected only the fresh one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
