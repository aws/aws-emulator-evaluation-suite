"""appsync-versioned-delete-keeps-tombstone-for-base-table-ttl-minutes."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-versioned-delete-keeps-tombstone-for-base-table-ttl-minutes"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_RETAIN_MINUTES = 30

_SCHEMA = """
schema { query: Query mutation: Mutation }
type Ticket { ticketId: ID! seat: String _version: Int _deleted: Boolean _lastChangedAt: AWSTimestamp }
type Query { noop: String }
type Mutation {
  addKept(ticketId: ID!, seat: String!): Ticket
  dropKept(ticketId: ID!, version: Int!): Ticket
  addPurged(ticketId: ID!, seat: String!): Ticket
  dropPurged(ticketId: ID!, version: Int!): Ticket
}
"""

_ADD = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'PutItem',
    key: util.dynamodb.toMapValues({ ticketId: ctx.args.ticketId }),
    attributeValues: util.dynamodb.toMapValues({ seat: ctx.args.seat }),
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_DROP = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return {
    operation: 'DeleteItem',
    key: util.dynamodb.toMapValues({ ticketId: ctx.args.ticketId }),
    _version: ctx.args.version,
  };
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_FIELDS = "{ ticketId seat _version _deleted _lastChangedAt }"


def _undo(fn, *gone_codes):
    """A cleanup that deletes with ``fn`` and treats only ``gone_codes`` as already deleted."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _poll(ctx, read, ok, label, cap_s=150.0):
    """Repeat ``read()`` until ``ok`` accepts it, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    stop = time.monotonic() + budget
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: not reached in {budget:.0f}s, last saw {got!r}")
        time.sleep(2)


def _ssl_context(ctx):
    verify = ctx.http_verify
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    tls = ssl.create_default_context()
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _post(ctx, url, key, query, variables):
    payload = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _role_not_ready(reply):
    """AppSync reports these while the data source role it was just given is not assumable yet."""
    for err in reply[1].get("errors") or []:
        text = str(err.get("message", ""))
        if text.startswith("Unable to assume role") or "security token included" in text:
            return True
    return False


def _table(ctx, ddb, prefix, keys):
    """An on-demand table keyed by ``keys`` (all strings, HASH first), ACTIVE; return its ARN."""
    name = ctx.unique_name(prefix)
    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in keys],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in zip(keys, ("HASH", "RANGE"))],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_undo(lambda: ddb.delete_table(TableName=name), "ResourceNotFoundException"))
    desc = _poll(ctx, lambda: ddb.describe_table(TableName=name)["Table"],
                 lambda t: t["TableStatus"] == "ACTIVE", f"table {name} ACTIVE")
    return name, desc["TableArn"]


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A delete through a versioned DynamoDB data source leaves a `_deleted` tombstone whose `_ttl`
    is the delete time plus baseTableTTL minutes; with baseTableTTL 0 the item is removed at once.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/versioned-data-sources.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    kept, kept_arn = _table(ctx, ddb, "sim2real-xsvc-kept-", ["ticketId"])
    purged, purged_arn = _table(ctx, ddb, "sim2real-xsvc-purged-", ["ticketId"])
    delta, delta_arn = _table(ctx, ddb, "sim2real-xsvc-changes-", ["ds_pk", "ds_sk"])

    role = ctx.unique_name("sim2real-xsvc-tomb-")
    iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    arns = [kept_arn, purged_arn, delta_arn]
    iam.put_role_policy(RoleName=role, PolicyName="tickets", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem", "dynamodb:Query"],
            "Resource": arns + [f"{a}/*" for a in arns]}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="tickets"),
                         "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-tomb-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})
    api = api["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    schema = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert schema["status"] == "SUCCESS", f"schema creation ended as {schema!r}"
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    js = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    sync = {"conflictDetection": "VERSION", "conflictHandler": "OPTIMISTIC_CONCURRENCY"}
    for source, table, minutes, add, drop in (("keptTickets", kept, _RETAIN_MINUTES, "addKept",
                                               "dropKept"),
                                              ("purgedTickets", purged, 0, "addPurged",
                                               "dropPurged")):
        appsync.create_data_source(
            apiId=api_id, name=source, type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
            dynamodbConfig={"tableName": table, "awsRegion": ctx.region, "versioned": True,
                            "deltaSyncConfig": {"baseTableTTL": minutes,
                                                "deltaSyncTableName": delta,
                                                "deltaSyncTableTTL": 30}})
        for field, code in ((add, _ADD), (drop, _DROP)):
            appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName=field,
                                    dataSourceName=source, code=code, runtime=js,
                                    syncConfig=sync)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    def mutate(field, args, sig):
        query = f"mutation M({sig}) {{ {field}({', '.join(f'{a}: ${a}' for a in args)}) {_FIELDS} }}"
        status, body = _poll(ctx, lambda: _post(ctx, url, key, query, args),
                             lambda r: not _role_not_ready(r), "the data source role usable")
        assert status == 200 and not body.get("errors"), f"{field} failed: {status} {body!r}"
        return body["data"][field]

    ticket = "t-" + kept[-8:]
    add_sig = "$ticketId: ID!, $seat: String!"
    drop_sig = "$ticketId: ID!, $version: Int!"
    for add in ("addKept", "addPurged"):
        made = mutate(add, {"ticketId": ticket, "seat": "row-4"}, add_sig)
        assert (made["_version"], made["_deleted"]) == (1, None), f"{add} returned {made!r}"

    def stored(table):
        return ddb.get_item(TableName=table, Key={"ticketId": {"S": ticket}},
                            ConsistentRead=True).get("Item")

    before = time.time()
    dropped = mutate("dropKept", {"ticketId": ticket, "version": 1}, drop_sig)
    after = time.time()
    assert (dropped["_version"], dropped["_deleted"]) == (2, True), f"dropKept returned {dropped!r}"
    tomb = stored(kept)
    assert tomb is not None, "the retained data source removed the item instead of tombstoning it"
    assert (tomb["_deleted"], tomb["_version"], tomb["seat"]) == (
        {"BOOL": True}, {"N": "2"}, {"S": "row-4"}), f"the tombstone row is {tomb!r}"
    expires = int(tomb["_ttl"]["N"])
    window = _RETAIN_MINUTES * 60
    # The runner's clock brackets the delete; allow a minute of skew either side.
    assert before + window - 60 <= expires <= after + window + 60, (
        f"tombstone _ttl {expires} is not {_RETAIN_MINUTES} min after the delete "
        f"(between {before + window - 60:.0f} and {after + window + 60:.0f})"
    )
    changed_s = int(tomb["_lastChangedAt"]["N"]) / 1000.0
    assert abs(expires - (changed_s + window)) <= 5, (
        f"tombstone _ttl {expires} is not _lastChangedAt {changed_s:.0f} + {window} s"
    )

    dropped = mutate("dropPurged", {"ticketId": ticket, "version": 1}, drop_sig)
    assert dropped["_deleted"] is True, f"dropPurged returned {dropped!r}"
    assert stored(purged) is None, f"baseTableTTL 0 still holds the item: {stored(purged)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
