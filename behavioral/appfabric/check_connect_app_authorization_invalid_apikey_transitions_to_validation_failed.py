"""connect-app-authorization-invalid-apikey-transitions-to-validation-failed."""
from __future__ import annotations

import time
import uuid

from behavioral_harness import tags

CHECK = "connect-app-authorization-invalid-apikey-transitions-to-validation-failed"
GROUP = "state"
SERVICES = ["appfabric"]


def _af_client(ctx, service: str = "appfabric"):
    """A client pinned to us-east-1, an AppFabric region (ctx.region need not be one); every
    resource this check creates lives in that one region."""
    from botocore.config import Config

    return ctx.client(
        service, region="us-east-1", config=Config(retries={"max_attempts": 8, "mode": "standard"})
    )


def _reset_appfabric(appfabric):
    """Defensively clear any pre-existing app bundle before this check runs. AppFabric enforces
    a hard, non-adjustable quota of ONE app bundle per account/region, so a bundle orphaned by an
    earlier interrupted run would block every check that follows it -- clear the decks first."""
    from botocore.exceptions import ClientError

    try:
        bundles = appfabric.list_app_bundles(maxResults=100).get("appBundleSummaryList", [])
    except ClientError:
        return
    for b in bundles:
        arn = b["arn"]
        try:
            for auth in appfabric.list_app_authorizations(appBundleIdentifier=arn).get(
                "appAuthorizationSummaryList", []
            ):
                try:
                    appfabric.delete_app_authorization(
                        appBundleIdentifier=arn,
                        appAuthorizationIdentifier=auth["appAuthorizationArn"],
                    )
                except ClientError:
                    pass
            for ing in appfabric.list_ingestions(appBundleIdentifier=arn).get("ingestions", []):
                ing_arn = ing["arn"]
                try:
                    for dest in appfabric.list_ingestion_destinations(
                        appBundleIdentifier=arn, ingestionIdentifier=ing_arn
                    ).get("ingestionDestinations", []):
                        try:
                            appfabric.delete_ingestion_destination(
                                appBundleIdentifier=arn,
                                ingestionIdentifier=ing_arn,
                                ingestionDestinationIdentifier=dest["arn"],
                            )
                        except ClientError:
                            pass
                    try:
                        appfabric.stop_ingestion(appBundleIdentifier=arn, ingestionIdentifier=ing_arn)
                    except ClientError:
                        pass
                    appfabric.delete_ingestion(appBundleIdentifier=arn, ingestionIdentifier=ing_arn)
                except ClientError:
                    pass
            appfabric.delete_app_bundle(appBundleIdentifier=arn)
        except ClientError:
            pass


# sweep:never — ConnectAppAuthorization makes AppFabric exchange the OAuth code with Slack's token API, so it contacts a third-party identity provider or repository the run does not own
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """ConnectAppAuthorization on an oauth2 app authorization with a bogus auth code/redirect
    never validates -- it either rejects synchronously (ValidationException) or transitions the
    authorization to ConnectionValidationFailed, but it never reaches Connected."""
    from botocore.exceptions import ClientError

    appfabric = _af_client(ctx)
    _reset_appfabric(appfabric)
    bundle_arn = appfabric.create_app_bundle(
        clientToken=str(uuid.uuid4()), tags=[{"key": "env", "value": "sim2real"}]
    )["appBundle"]["arn"]
    ctx.on_cleanup(lambda: appfabric.delete_app_bundle(appBundleIdentifier=bundle_arn))

    tenant_id = ctx.unique_name("sim2real-tenant-")
    created = appfabric.create_app_authorization(
        appBundleIdentifier=bundle_arn,
        app="SLACK",
        authType="oauth2",
        credential={
            "oauth2Credential": {
                "clientId": "definitely-not-a-real-client-id",
                "clientSecret": "definitely-not-a-real-client-secret",
            }
        },
        tenant={"tenantIdentifier": tenant_id, "tenantDisplayName": "sim2real behavioral tenant"},
        tags=[{"key": "env", "value": "sim2real"}],
    )["appAuthorization"]
    auth_arn = created["appAuthorizationArn"]
    ctx.on_cleanup(
        lambda: appfabric.delete_app_authorization(
            appBundleIdentifier=bundle_arn, appAuthorizationIdentifier=auth_arn
        )
    )
    assert created["status"] == "PendingConnect", (
        f"expected PendingConnect immediately after CreateAppAuthorization, got {created['status']!r}"
    )

    try:
        appfabric.connect_app_authorization(
            appBundleIdentifier=bundle_arn,
            appAuthorizationIdentifier=auth_arn,
            authRequest={
                "code": "definitely-not-a-real-oauth-code",
                "redirectUri": "https://us-east-1.console.aws.amazon.com/appfabric/oauth2",
            },
        )
    except ClientError as err:
        # Synchronous rejection is an acceptable terminal outcome too: AppFabric refused to
        # even attempt the exchange with a code it can immediately tell is invalid. Either the
        # authorization stayed in PendingConnect (rejected before any state change) or it moved
        # to ConnectionValidationFailed (rejected after an attempted, failed, validation) -- but
        # it must never reach Connected.
        assert err.response["Error"]["Code"] == "ValidationException", (
            f"expected ValidationException, got {err.response['Error']['Code']!r}"
        )
        expected = (
            "The specified oauth2 app authorization configuration is not valid. The error returned "
            "by the application is: Slack returns error response from token API. error response "
            'from Slack: {"ok":false,"error":"invalid_code"}'
        )
        message = err.response["Error"].get("Message")
        assert message == expected, f"expected message {expected!r}, got {message!r}"
        still = appfabric.get_app_authorization(
            appBundleIdentifier=bundle_arn, appAuthorizationIdentifier=auth_arn
        )["appAuthorization"]
        assert still["status"] in ("PendingConnect", "ConnectionValidationFailed"), (
            f"expected PendingConnect or ConnectionValidationFailed after a synchronous reject, "
            f"got {still['status']!r}"
        )
        return


    def _get_status():
        return appfabric.get_app_authorization(
            appBundleIdentifier=bundle_arn, appAuthorizationIdentifier=auth_arn
        )["appAuthorization"]["status"]

    final_status = _poll_until(_get_status, lambda s: s != "PendingConnect")
    assert final_status == "ConnectionValidationFailed", (
        f"expected ConnectionValidationFailed, got {final_status!r}"
    )


def _poll_until(probe, predicate, timeout_s=120.0, interval_s=3.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last observed value={last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

