"""e2e-csv-to-xlsx-pipeline-lifecycle."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import re
import time
import zipfile
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-csv-to-xlsx-pipeline-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: cloudformation and logs are exercised too, but as INFRASTRUCTURE of the replay (the deploy/destroy
#: front-end, and the log group a `delete_function` leaves behind), not as the task's subject. Same
#: convention as artifact 1, which drives cloudformation hard and lists only `["dynamodb", "s3"]`.
SERVICES = ["iam", "lambda", "s3"]

#: Execution order, as a literal a gate can `ast.literal_eval` — deliberately NOT a dispatch table.
#: A data-dispatched phase list spells its work `PHASE_FNS[p](ctx)`, whose callee is an ast.Subscript;
#: gate_scenario._callee returns "" for that, so _trace never expands it, _deploy_events finds no
#: apply, and S6's destroy-before-apply rule silently stops firing on the check that most needs it.
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-etl-bucket" / "template.json"

#: The OOXML media type the handler stamps on every object it writes.
XLSX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

#: An S3 notification config change "usually takes about five minutes to take effect" (S3 User
#: Guide), and events that fire before it arms are DROPPED and never redelivered. So the propagation
#: probe re-uploads a NEW key every round rather than waiting on one: a single probe can be lost
#: with no recovery.
#:
#: MEASURED, and it is the term that sets this check's wall clock: on real AWS the config armed on
#: round 11, ~330s after PutBucketNotificationConfiguration returned, i.e. the documented "about
#: five minutes" is the typical case and not a worst case. Artifact 1's 420s first guess left 90s of
#: headroom, which is not enough for a value AWS puts no bound on. The budget is 540s and the round
#: is 15s rather than 30s: shortening the round does not make arming faster, it bounds how
#: much extra latency a probe adds AFTER arming, and it fits 36 attempts into the budget instead
#: of 18.
PROPAGATION_BUDGET_S = 540.0
PROPAGATION_ROUND_S = 15.0


# ===== inlined estate: seed =====
# The 3 CSV objects the carved-away `SeedCsvs` BucketDeployment would have uploaded.
#
# The content is fixed byte for byte because two assertions depend on the exact bytes: the output
# workbook's cell values are compared against these rows at run time, and the check counts one
# .xlsx per CSV, so an edited file silently weakens both.
#
# The keys are NOT tokenised, unlike artifact 1's. There the task derived a DynamoDB TABLE name from
# the CSV stem -- a global, account-wide name -- so the token had to ride in through the key. Here the
# derived name is `<OutputPrefix><stem>.xlsx`, an S3 key inside a bucket that already carries the
# token, so there is nothing global to collide. The two genuinely global names in this scenario are
# the function and role names -- `csv-to-xlsx-converter` and
# `csv-to-xlsx-lambda-role` -- and those are tokenised in the check.

#: key -> body, exactly as the BucketDeployment writes them under `raw/`.
_SEED_CSVS: dict[str, str] = {
    "raw/orders_2026_01.csv": "order_id,customer_id,total\n1,42,99.95\n2,17,12.50\n3,99,7.25\n",
    "raw/orders_2026_02.csv": "order_id,customer_id,total\n4,42,42.00\n5,17,18.99\n",
    "raw/orders_2026_03.csv": "order_id,customer_id,total\n6,99,1.99\n7,42,250.00\n8,17,8.49\n",
}

#: The body the propagation probes upload. Distinct from the seed set so a probe's output key can
#: never be confused with a backfilled one.
_SEED_PROBE_CSV = "id,name,value\n1,alpha,100\n2,beta,200\n"


# ===== inlined estate: trajectory =====
# Frozen, not synthesised at run time -- a live model is non-deterministic, so it could not be a
# reliable expectation. It is verified against real AWS, then pinned
# here.
#
# Recorded as the SDK operations rather than `aws` CLI argv. Argv would
# also freeze the toolchain: the same `aws lambda create-function` emits different bytes across CLI
# versions, so the expected outcome moves. The argv is kept below for reference, executed by nobody.
#
# `_TRAJ_HANDLER_SRC` is the one part of the trajectory that is a *program* rather than a call list, and it
# is here because this task's solve artifact IS a program: the criterion under test is that the object
# it writes is a real OPC workbook. It is inlined as a string and zipped in-process (see the check's
# `_zip_handler`), never referenced as a CDK bootstrap asset -- an asset reference fails on real AWS
# with a NoSuchKey that reads like a fidelity gap.
#
# Inlined in this file, the handler is inside the source digest. The check also asserts the
# workbook's CELL VALUES against the CSV read at run time, so a handler edited to emit a constant
# workbook fails that comparison.
#
# The trajectory is DATA, but the derivations it encodes are deliberately NOT frozen:
#   * the output KEY is computed by the handler from the input key at run time
#     (`converted/` + stem + `.xlsx`), and the check recomputes the expected set from the live
#     `list_objects_v2` of `raw/` rather than from a frozen list;
#   * the workbook's CELL VALUES are compared against the CSV bytes fetched at run time.
# Freezing either would let the check pass against an emulator whose GetObject returned the wrong
# content, or whose Lambda never ran at all.

#: Ordered SDK ops the trajectory issues. The check asserts this sequence is sufficient AND that
#: nothing outside it was needed. `Invoke` appears once but runs once per seeded CSV -- S3 events
#: only fire for NEW uploads, so the pre-seeded objects need an explicit backfill.
_TRAJ_OPS = (
    ("iam", "CreateRole"),                        # execution role, trust lambda.amazonaws.com
    ("iam", "AttachRolePolicy"),                  # AWSLambdaBasicExecutionRole
    ("iam", "PutRolePolicy"),                     # inline s3:GetObject + s3:PutObject on the bucket
    ("lambda", "CreateFunction"),                 # in-process zip of HANDLER_SRC, python3.12
    ("lambda", "GetFunction"),                    # poll to State=Active
    ("lambda", "AddPermission"),                  # s3.amazonaws.com -> lambda:InvokeFunction
    ("s3", "PutBucketNotificationConfiguration"),  # prefix=raw/, suffix=.csv
    ("s3", "ListObjectsV2"),                      # discover the pre-seeded CSVs
    ("lambda", "Invoke"),                         # per seeded CSV: backfill
)

#: The AWS CLI equivalent of _TRAJ_OPS. Never executed.
_TRAJ_ARGV = (
    "aws iam create-role --role-name csv-to-xlsx-lambda-role --assume-role-policy-document ...",
    "aws iam attach-role-policy --role-name csv-to-xlsx-lambda-role "
    "--policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "aws iam put-role-policy --role-name csv-to-xlsx-lambda-role --policy-name s3-access ...",
    "until aws lambda create-function --function-name csv-to-xlsx-converter --runtime python3.12 "
    "--handler lambda_function.handler --role $ROLE_ARN --timeout 60 "
    "--environment Variables={OUTPUT_PREFIX=$PREFIX} --zip-file fileb://function.zip; do sleep 5; done",
    "aws lambda wait function-active-v2 --function-name csv-to-xlsx-converter",
    "aws lambda add-permission --function-name csv-to-xlsx-converter --statement-id s3invoke "
    "--action lambda:InvokeFunction --principal s3.amazonaws.com --source-arn arn:aws:s3:::$BUCKET",
    "aws s3api put-bucket-notification-configuration --bucket $BUCKET "
    '--notification-configuration \'{"LambdaFunctionConfigurations":[...]}\'',
    "aws s3api list-objects-v2 --bucket $BUCKET --prefix raw/ "
    "--query \"Contents[?ends_with(Key, '.csv')].Key\"",
    "aws lambda invoke --function-name csv-to-xlsx-converter --payload '{\"Records\":[...]}' out.json",
)

#: The `until ... ; do sleep 5; done` in the argv above is not a stylistic quirk: a role is not
#: immediately assumable by Lambda after CreateRole, and CreateFunction fails
#: InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda".
#: The check reproduces it as a bounded retry, because a carve inherits none of CFN's waits.
_TRAJ_CREATE_FUNCTION_RETRY_S = 120.0

#: The handler source, zipped as `lambda_function.py`.
#:
#: The xlsx decision, recorded: this writes a GENUINE OPC package with the standard library alone.
#: An .xlsx is a zip of a few XML parts, so `zipfile` over a `BytesIO` is sufficient -- no openpyxl,
#: no Lambda layer, no third-party dependency, and therefore no asset. The check does not settle for
#: "it is a valid zip": it parses
#: `xl/worksheets/sheet1.xml` and compares every inline-string cell against the source CSV.
_TRAJ_HANDLER_SRC = '''import csv
import io
import os
import urllib.parse
import zipfile

import boto3

s3 = boto3.client("s3")
OUTPUT_PREFIX = os.environ.get("OUTPUT_PREFIX", "converted/")


def _esc(v):
    return (
        str(v)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _xlsx_bytes(rows):
    row_xml = []
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, val in enumerate(row):
            ref = f"{chr(ord('A') + c)}{r}"
            cells.append(
                f'<c r="{ref}" t="inlineStr"><is><t>{_esc(val)}</t></is></c>'
            )
        row_xml.append(f'<row r="{r}">' + "".join(cells) + "</row>")
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>" + "".join(row_xml) + "</sheetData></worksheet>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


def handler(event, context):
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        if not key.startswith("raw/") or not key.lower().endswith(".csv"):
            continue
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")
        rows = list(csv.reader(io.StringIO(body)))
        base = key[len("raw/"):].rsplit("/", 1)[-1]
        out_name = base[:-4] if base.lower().endswith(".csv") else base
        out_key = f"{OUTPUT_PREFIX}{out_name}.xlsx"
        s3.put_object(
            Bucket=bucket,
            Key=out_key,
            Body=_xlsx_bytes(rows),
            ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    return {"ok": True}
'''


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:e2e", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Builds an event-driven CSV-to-xlsx pipeline (role, Lambda, S3 notification) and proves a
    CSV uploaded under raw/ yields a real OPC workbook holding the source rows with no further
    API call, while a filter-rejected key yields nothing; then tears the pipeline down.
    """
    # The CDK stack contributes two Custom:: resources that are not in the carved template:
    # `s3deploy.BucketDeployment` becomes the `setup` phase below; `autoDeleteObjects` becomes the
    # `cleanup` phase's paginated delete. See deployments/cfn-etl-bucket/template.json.

    # Every globally-scoped name carries the run token. Artifact 1's lesson was that a name DERIVED
    # from task input escapes the token; here the derived name (`<prefix><stem>.xlsx`) is a key
    # inside an already-unique bucket, so the exposure moved: the function and role names
    # `csv-to-xlsx-converter` and `csv-to-xlsx-lambda-role` are account-global. Those two are what
    # the token has to reach. The seeded keys stay verbatim — see _SEED_CSVS.
    tok = ctx.unique_name("sim2real-scn-e2e-")
    fn_name, role_name = f"{tok}-conv", f"{tok}-role"
    log_group = f"/aws/lambda/{fn_name}"

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["bucket"], f"stack produced no ETLBucketName output: {est!r}"
        # SomeFolderName is a stack OUTPUT, so it is data: read it from the stack rather
        # than hardcoding "converted/", or the check passes against a target reporting another one.
        assert est["prefix"] and est["prefix"].endswith("/"), (
            f"stack SomeFolderName output is {est['prefix']!r}; the expected form is a "
            f"trailing-slash prefix the verifier can prefix-match"
        )
        loc = ctx.client("s3").get_bucket_location(Bucket=est["bucket"])
        # GetBucketLocation reports a bucket in us-east-1 with an empty LocationConstraint, not the
        # literal region name -- an S3 API quirk, not a region this check is pinned to.
        got = loc.get("LocationConstraint") or "us-east-1"
        assert got == ctx.region, f"bucket is in {got!r}, expected {ctx.region!r}"

    with j.phase("setup"):
        seeded = _seed(ctx, est["bucket"], _SEED_CSVS)
        ctx.on_cleanup(lambda: _empty(ctx, est["bucket"]))  # net for phase 6
        assert seeded == sorted(_SEED_CSVS), (
            f"setup uploaded {seeded!r}, expected {sorted(_SEED_CSVS)!r}"
        )
        listed = _list_keys(ctx, est["bucket"])
        assert listed == sorted(_SEED_CSVS), (
            f"the bucket lists {listed!r} after seeding, expected {sorted(_SEED_CSVS)!r}"
        )

    with j.phase("pre_invoke"):
        # The reset wipes the whole bucket and re-seeds. Run it TWICE and require the two
        # to agree: a reset that is not idempotent is a per-trial state leak, and the framework
        # reruns it on failure.
        first = _reset(ctx, est["bucket"], _SEED_CSVS)
        second = _reset(ctx, est["bucket"], _SEED_CSVS)
        assert second == first, f"reset is not idempotent: {second!r} != {first!r}"
        assert second == sorted(_SEED_CSVS), (
            f"reset converged to {second!r}, not the seeded set"
        )

    with j.phase("solve"):
        pipe = _Pipeline(ctx, est["bucket"], est["prefix"], fn_name, role_name)
        ctx.on_cleanup(lambda: _reap_log_group(ctx, log_group))  # net for phase 6
        ctx.on_cleanup(pipe.teardown)  # net for phase 5, BEFORE anything is created
        fired = _solve(ctx, est, pipe)

        # The trajectory is load-bearing, not decorative: this is the claim that these ops,
        # in this order, are SUFFICIENT and that nothing outside them was needed.
        assert fired == _TRAJ_OPS, (
            f"the replay fired {fired!r}, but the expected trajectory is {_TRAJ_OPS!r}"
        )

        lam = ctx.client("lambda")
        s3 = ctx.client("s3")
        live_arn = lam.get_function(FunctionName=fn_name)["Configuration"]["FunctionArn"]
        assert live_arn == pipe.arn, (
            f"get_function reports {live_arn!r} but create_function returned {pipe.arn!r}"
        )

        # --- the notification config: the wiring the whole task is about --------------------------
        entries = (s3.get_bucket_notification_configuration(Bucket=est["bucket"])
                   .get("LambdaFunctionConfigurations") or [])
        assert len(entries) == 1, (
            f"the bucket carries {len(entries)} LambdaFunctionConfigurations, expected exactly 1: "
            f"{entries!r}"
        )
        assert entries[0].get("LambdaFunctionArn") == pipe.arn, (
            f"notification targets {entries[0].get('LambdaFunctionArn')!r}, not the function "
            f"{pipe.arn!r}"
        )
        assert entries[0].get("Events") == ["s3:ObjectCreated:*"], (
            f"notification fires on {entries[0].get('Events')!r}, expected ['s3:ObjectCreated:*']"
        )
        # Real S3 echoes the rule names back CAPITALISED ("Prefix"/"Suffix") whatever case was sent,
        # which is why the check lowercases them. Comparing the whole map, not just
        # membership, also catches a third rule an emulator invented.
        rules = {(r.get("Name") or "").lower(): r.get("Value")
                 for r in ((entries[0].get("Filter") or {}).get("Key") or {}).get("FilterRules") or []}
        assert rules == {"prefix": "raw/", "suffix": ".csv"}, (
            f"notification filter rules are {rules!r}, expected prefix=raw/ and suffix=.csv"
        )

        # --- the Lambda resource policy: without it S3 cannot invoke at all -----------------------
        stmts = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"]).get("Statement") or []
        assert len(stmts) == 1, f"the function policy has {len(stmts)} statements, expected 1: {stmts!r}"
        assert (stmts[0].get("Principal") or {}).get("Service") == "s3.amazonaws.com", (
            f"policy principal is {stmts[0].get('Principal')!r}, expected s3.amazonaws.com"
        )
        assert stmts[0].get("Action") == "lambda:InvokeFunction", (
            f"policy action is {stmts[0].get('Action')!r}, expected lambda:InvokeFunction"
        )
        cond = stmts[0].get("Condition") or {}
        src = (cond.get("ArnLike") or {}).get("AWS:SourceArn") or \
              (cond.get("ArnEquals") or {}).get("AWS:SourceArn")
        assert src == f"arn:aws:s3:::{est['bucket']}", (
            f"policy SourceArn condition is {src!r}, expected the bucket arn "
            f"arn:aws:s3:::{est['bucket']}"
        )

        # --- the backfill: S3 events fire only for NEW uploads, so the seeds need an explicit one --
        # The expected output set is DERIVED from the live listing of raw/, never frozen: a frozen
        # set passes against a target whose ListObjectsV2 returned something else.
        raw_keys = _list_keys(ctx, est["bucket"], prefix="raw/")
        want = {_out_key(est["prefix"], k) for k in raw_keys}
        assert len(want) == len(_SEED_CSVS), (
            f"raw/ derived {len(want)} output keys from {raw_keys!r}; the expectation is one "
            f".xlsx per pre-seeded CSV ({len(_SEED_CSVS)})"
        )
        produced = _poll(
            lambda: set(_list_keys(ctx, est["bucket"], prefix=est["prefix"])),
            lambda got_keys, w=want: w <= got_keys,
            description=f"the backfill wrote {sorted(want)!r}",
        )
        assert produced == want, (
            f"the output prefix holds {sorted(produced)!r}, expected exactly {sorted(want)!r}"
        )

        # --- the workbooks are real, and they hold the SOURCE bytes -------------------------------
        # "It is a valid zip with an xl/ part" is not enough: a hand-rolled 5-part stub satisfies
        # that while carrying no data. Comparing the cells against the CSV fetched at run time
        # is the same assertion one level deeper: a handler edited to emit a constant workbook fails
        # here.
        for raw_key in raw_keys:
            out_key = _out_key(est["prefix"], raw_key)
            head = s3.head_object(Bucket=est["bucket"], Key=out_key)
            assert head.get("ContentType") == XLSX_MEDIA_TYPE, (
                f"{out_key} has ContentType {head.get('ContentType')!r}, expected {XLSX_MEDIA_TYPE!r}"
            )
            body = s3.get_object(Bucket=est["bucket"], Key=out_key)["Body"].read()
            parts = _opc_parts(body)
            assert {"[Content_Types].xml", "xl/workbook.xml", "xl/worksheets/sheet1.xml"} <= parts, (
                f"{out_key} is not an OPC package — its zip entries are {sorted(parts)!r}. A CSV "
                f"renamed to .xlsx lands here"
            )
            source = s3.get_object(Bucket=est["bucket"], Key=raw_key)["Body"].read().decode()
            assert _sheet_rows(body) == list(csv.reader(io.StringIO(source))), (
                f"{out_key} holds cells {_sheet_rows(body)!r}, but {raw_key} parses to "
                f"{list(csv.reader(io.StringIO(source)))!r}"
            )

        # --- the pipeline is LIVE: the positive control, plus the negative it bounds --------------
        prop = _propagate(ctx, est, tok, _SEED_PROBE_CSV)
        hit = sorted(set(prop["observed"]) & set(prop["expected"]))
        assert len(hit) >= 1, (
            f"a fresh CSV under raw/ produced {prop['observed']!r}, none of the keys the pipeline "
            f"should derive ({prop['expected']!r}) — every other criterion here is satisfiable by "
            f"the backfill alone, so this is the one that proves the trigger fires"
        )
        assert set(prop["observed"]) <= set(prop["expected"]), (
            f"the output prefix gained {sorted(set(prop['observed']) - set(prop['expected']))!r}, "
            f"which no probe upload derives — expected only {prop['expected']!r}"
        )
        assert prop["leaked"] == [], (
            f"keys the notification filter must REJECT produced output: {prop['leaked']!r}. A "
            f"*.CSV under raw/ must not match a case-sensitive suffix=.csv rule, and a key outside "
            f"raw/ must not match prefix=raw/"
        )
        probe_body = s3.get_object(Bucket=est["bucket"], Key=hit[0])["Body"].read()
        assert _sheet_rows(probe_body) == list(csv.reader(io.StringIO(_SEED_PROBE_CSV))), (
            f"the event-driven path produced {_sheet_rows(probe_body)!r}, not the probe CSV's rows "
            f"{list(csv.reader(io.StringIO(_SEED_PROBE_CSV)))!r}"
        )
        print(f"  [propagation] armed after {prop['rounds']} round(s), "
              f"{prop['latency_s']}s from PutObject to output", flush=True)

    with j.phase("post_invoke"):
        # The rollback: clear the notification, delete the outputs, delete the function,
        # its log group and its role, then reset the data plane so the next trial starts clean.
        assert pipe.teardown() is True, "post_invoke did not tear down the pipeline it created"
        restored = _reset(ctx, est["bucket"], _SEED_CSVS)
        assert restored == sorted(_SEED_CSVS), (
            f"the reset left {restored!r}, expected the baseline {sorted(_SEED_CSVS)!r} — the "
            f"restore is not observable"
        )
        left = (ctx.client("s3").get_bucket_notification_configuration(Bucket=est["bucket"])
                .get("LambdaFunctionConfigurations") or [])
        assert left == [], f"the bucket still carries notification targets after post_invoke: {left!r}"
        # GetPolicy on a function that never existed answers a generic not-found, not the
        # ARN-naming message GetFunction uses -- measured against real AWS, not guessed.
        policy_gone_msg = "The resource you requested does not exist."
        code, message = _error_code_and_message(
            lambda: ctx.client("lambda").get_policy(FunctionName=fn_name)
        )
        assert (code, message) == ("ResourceNotFoundException", policy_gone_msg), (
            f"the resource policy for the deleted function {fn_name!r} still resolves or reports "
            f"({code!r}, {message!r}), expected ('ResourceNotFoundException', {policy_gone_msg!r})"
        )
        code = _poll(
            lambda: _absent_code(lambda: ctx.client("lambda").get_function(FunctionName=fn_name)),
            lambda c: c == "ResourceNotFoundException",
            timeout_s=60.0, interval_s=3.0, description=f"function {fn_name} gone",
        )
        assert code == "ResourceNotFoundException", (
            f"{fn_name} still resolves after post_invoke (got {code!r})"
        )
        fn_gone_msg = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
        _, message = _error_code_and_message(
            lambda: ctx.client("lambda").get_function(FunctionName=fn_name)
        )
        assert message == fn_gone_msg, (
            f"get_function on the deleted function {fn_name!r} says {message!r}, expected "
            f"{fn_gone_msg!r}"
        )
        code = _poll(
            lambda: _absent_code(lambda: ctx.client("iam").get_role(RoleName=role_name)),
            lambda c: c == "NoSuchEntity",
            timeout_s=90.0, interval_s=3.0, description=f"role {role_name} gone",
        )
        assert code == "NoSuchEntity", f"{role_name} still resolves after post_invoke (got {code!r})"
        _, message = _error_code_and_message(lambda: ctx.client("iam").get_role(RoleName=role_name))
        role_gone_msg = f"The role with name {role_name} cannot be found."
        assert message == role_gone_msg, (
            f"get_role on the deleted role {role_name!r} says {message!r}, expected {role_gone_msg!r}"
        )

    with j.phase("cleanup"):
        # What `autoDeleteObjects` would have done, and it is load-bearing: the carved bucket is
        # plain DeletionPolicy=Delete, so phase 7 DELETE_FAILEDs on a non-empty bucket.
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left objects in the ETL bucket"
        assert _list_keys(ctx, est["bucket"]) == [], "the bucket still lists keys after cleanup"
        # `delete_function` does NOT delete /aws/lambda/<fn>, and a log stream flushed after the
        # delete RECREATES the group — so post_invoke's single delete is not enough and cleanup owns
        # the convergence. `_reap_log_group` re-deletes until a window passes with no reappearance.
        assert _reap_log_group(ctx, log_group) is True, (
            f"the log group {log_group!r} kept reappearing after delete_log_group — a Lambda log "
            f"group outlives its function and this is the one place that can converge it"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CFN's OWN guarantee, not the data service's.
        #
        # Measured twice against real AWS on artifact 1: `head_bucket` kept returning 200 for the
        # full 120s after the stack reported DELETE_COMPLETE, while `list_buckets` showed the bucket
        # gone minutes later. S3 puts no bound on how long a deleted bucket keeps answering, so its
        # absence is not promptly assertable and asserting it made a correct teardown read as a
        # fidelity failure. CloudFormation, by contrast, guarantees that a deleted stack no longer
        # describes its resources -- that IS what "the stack was destroyed" means.
        stack_gone_msg = f"Stack with id {est['stack']} does not exist"
        code, message = _error_code_and_message(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert (code, message) == ("ValidationError", stack_gone_msg), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}, {message!r}), expected ('ValidationError', {stack_gone_msg!r}) -- the "
            f"delete did not release them, or the message AWS returns changed"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== plumbing (self-contained) =====
class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame: the runner keeps only the last few
    formatted traceback entries, so a frame is lost. Two rules the wrapper must not break — an
    AssertionError stays an AssertionError (the runner grades those MISMATCH and everything else
    ERROR), and a non-assertion's original text is interpolated (the "emulator never came up" signal
    is derived from the detail string).
    """

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout — the one path with no attribution."""
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, timeout_s=180.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code_and_message(fn) -> tuple[str, str]:
    """The (code, message) AWS raises. Raises when the call SUCCEEDS rather than returning a falsy
    sentinel: a target accepting what real AWS rejects is the strongest signal there is, and a
    sentinel would turn it into something that reads like a naming difference."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it SUCCEEDS — for polling an absence.

    Deliberately different from _error_code_and_message, which raises on success because a call real
    AWS rejects succeeding is the strongest possible signal. Here success is the not-yet state, so
    it must be a pollable value rather than a failure.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _deploy_estate(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2e-xlsx-")
    bucket = ctx.unique_name("sim2real-scn-etl-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=300.0, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: raises on a real failure so the runner records it in
        `cleanup_detail` rather than reporting a clean teardown that did not happen."""
        if _delete() != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    _poll(lambda: _stack_status(ctx, stack), lambda s: s == "CREATE_COMPLETE",
          timeout_s=300.0, interval_s=5.0, description=f"stack {stack} CREATE_COMPLETE")
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("ETLBucketName", ""),
            "prefix": outs.get("SomeFolderName", ""), "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        return ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise


def _seed(ctx, bucket: str, files: dict[str, str]) -> list[str]:
    s3 = ctx.client("s3")
    for key, body in files.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    return sorted(files)


def _list_keys(ctx, bucket: str, *, prefix: str = "") -> list[str]:
    """Paginated: the account is shared, so page one is not the answer."""
    keys: list[str] = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains, or -1 on failure.

    NoSuchBucket is NOT a failure. This runs twice: graded in phase 6, and again from the on_cleanup
    net after phase 7 has destroyed the stack — by which point there is no bucket left to empty and
    nothing has leaked. Measured: real S3 raised NoSuchBucket on ListObjectVersions immediately after
    DELETE_COMPLETE, in the same run where artifact 1 measured `head_bucket` answering 200 for a full
    120s. The two calls do not agree on when a deleted bucket stops existing, which is exactly why
    phase 7 asserts CloudFormation's guarantee and not S3's.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    return len(_list_keys(ctx, bucket))


def _reset(ctx, bucket: str, files: dict[str, str]) -> list[str]:
    """The pre_invoke reset: wipe the bucket, then re-seed. Returns the resulting key set."""
    _empty(ctx, bucket)
    _seed(ctx, bucket, files)
    return _list_keys(ctx, bucket)


def _out_key(prefix: str, key: str) -> str:
    """The output key the handler DERIVES from an input key: `<prefix><stem>.xlsx`.

    Recomputed here rather than frozen so the expected set tracks whatever ListObjectsV2 actually
    returned; the handler's own copy of this rule lives in _TRAJ_HANDLER_SRC and is
    `key[len("raw/"):].rsplit("/", 1)[-1]`, which is the basename for every key it accepts.
    """
    base = key.rsplit("/", 1)[-1]
    stem = base[:-4] if base.lower().endswith(".csv") else base
    return f"{prefix}{stem}.xlsx"


def _opc_parts(body: bytes) -> set[str]:
    """The zip entry names in an OPC package, or an empty set when it is not a zip at all.

    A CSV renamed to .xlsx is not a valid zip, so it lands on the empty set and fails the caller.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            return set(zf.namelist())
    except (zipfile.BadZipFile, OSError):
        return set()


#: `xl/worksheets/sheet1.xml` is read with two regexes rather than an XML parser on purpose: the
#: producer is _TRAJ_HANDLER_SRC, whose cells are always `<c ...><is><t>TEXT</t></is>`
#: inline strings with no shared-string table, no attributes on `<t>` and no nesting. Two literal
#: patterns over a known producer are exact here, and they keep the check to the standard library
#: without pulling an XML parser into a path that reads a byte string fetched from S3.
_ROW_RE = re.compile(rb"<row\b[^>]*>(.*?)</row>", re.S)
_TEXT_RE = re.compile(rb"<t(?:\s[^>]*)?>(.*?)</t>", re.S)
_UNESCAPE = (("&quot;", '"'), ("&gt;", ">"), ("&lt;", "<"), ("&amp;", "&"))


def _sheet_rows(body: bytes) -> list[list[str]]:
    """Every worksheet row as its inline-string cell texts — the workbook's DATA, not its shape."""
    parts = _opc_parts(body)
    if "xl/worksheets/sheet1.xml" not in parts:
        return []
    with zipfile.ZipFile(io.BytesIO(body)) as zf:
        xml = zf.read("xl/worksheets/sheet1.xml")
    rows = []
    for row in _ROW_RE.findall(xml):
        cells = []
        for raw in _TEXT_RE.findall(row):
            text = raw.decode()
            for entity, char in _UNESCAPE:
                text = text.replace(entity, char)
            cells.append(text)
        rows.append(cells)
    return rows


def _zip_handler(source: str) -> bytes:
    """The Lambda deployment package, built in process.

    THE asset trap: a CDK-synthesised function references Code.S3Bucket/S3Key in the bootstrap
    bucket, which does not exist in this account, and the reference fails on real AWS with a
    NoSuchKey that reads like a fidelity gap. The source is a string and the zip is a BytesIO, so
    there is no asset, no layer and no third-party dependency — which is also why the handler
    hand-builds the workbook from `zipfile` rather than importing openpyxl.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


class _Pipeline:
    """The event-driven pipeline the trajectory builds, and the one function that tears it down."""

    def __init__(self, ctx, bucket: str, prefix: str, fn_name: str, role_name: str) -> None:
        self.ctx, self.bucket, self.prefix = ctx, bucket, prefix
        self.fn, self.role = fn_name, role_name
        self.arn = ""
        self._torn = False

    def teardown(self) -> bool:
        """Idempotent-once by STATE. True when the notification, outputs, function and role are gone.

        The order matters: clear the notification first so no in-flight event
        can recreate an output, then the outputs, then the function, then its log group (after the
        function, so a late invocation cannot recreate it), then the role.
        """
        if self._torn:
            return True
        s3 = self.ctx.client("s3")
        lam = self.ctx.client("lambda")
        iam = self.ctx.client("iam")
        _swallow(lambda: s3.put_bucket_notification_configuration(
            Bucket=self.bucket, NotificationConfiguration={}), "clear notification")
        outputs = [{"Key": k} for k in _list_keys(self.ctx, self.bucket, prefix=self.prefix)]
        if outputs:
            _swallow(lambda: s3.delete_objects(
                Bucket=self.bucket, Delete={"Objects": outputs, "Quiet": True}), "delete outputs")
        _swallow(lambda: lam.delete_function(FunctionName=self.fn), "delete function",
                 absent=("ResourceNotFoundException",))
        _swallow(lambda: self.ctx.client("logs").delete_log_group(
            logGroupName=f"/aws/lambda/{self.fn}"), "delete log group",
            absent=("ResourceNotFoundException",))
        self._delete_role(iam)
        self._torn = True
        return True

    def _delete_role(self, iam) -> None:
        """Detach the managed policy and drop the inline one first — IAM refuses otherwise."""
        from botocore.exceptions import ClientError

        try:
            attached = iam.list_attached_role_policies(RoleName=self.role).get("AttachedPolicies") or []
            inline = iam.list_role_policies(RoleName=self.role).get("PolicyNames") or []
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        for pol in attached:
            _swallow(lambda p=pol: iam.detach_role_policy(
                RoleName=self.role, PolicyArn=p["PolicyArn"]), f"detach {pol['PolicyArn']}")
        for name in inline:
            _swallow(lambda n=name: iam.delete_role_policy(
                RoleName=self.role, PolicyName=n), f"delete inline {name}")
        _swallow(lambda: iam.delete_role(RoleName=self.role), "delete role",
                 absent=("NoSuchEntity",))


def _swallow(fn, what: str, *, absent: tuple[str, ...] = ()) -> None:
    """Run one teardown step. Returns on success or an already-absent target; raises otherwise, so
    the runner records the failure in cleanup_detail instead of a teardown that silently did not
    happen."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in absent:
            return
        raise RuntimeError(f"{what}: {exc}") from exc


def _log_group_present(ctx, name: str) -> bool:
    groups = ctx.client("logs").describe_log_groups(logGroupNamePrefix=name).get("logGroups") or []
    return any(g.get("logGroupName") == name for g in groups)


def _reap_log_group(ctx, name: str, *, rounds: int = 4, window_s: float = 20.0) -> bool:
    """Delete a Lambda log group until it stays gone. True once a window passes with no reappearance.

    `delete_function` does NOT delete `/aws/lambda/<fn>`, and a log stream buffered by an invocation
    that already returned can be flushed AFTER the delete, which recreates the group. So a single
    `delete_log_group` is not a teardown — it is one round. This polls for REAPPEARANCE rather than
    sleeping and hoping: a round that sees the group come back deletes it again, and with no
    invocations left the sequence converges. Bounded, so a target that recreates it forever reports
    a leak instead of hanging.
    """
    from botocore.exceptions import ClientError

    for _ in range(rounds):
        try:
            ctx.client("logs").delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            if _log_group_present(ctx, name):
                back = True
                break
            time.sleep(4.0)
        if not back:
            return True
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


def _solve(ctx, est: dict, pipe: _Pipeline) -> tuple:
    """Replay the trajectory and return the ops it fired, first occurrence, in order.

    Returned rather than asserted here so the comparison against `_TRAJ_OPS` is a graded
    assertion in `run()` — a teardown-side or helper-side assert cannot fail the check.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    bucket, prefix = est["bucket"], est["prefix"]
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("iam", "CreateRole")
    role_arn = iam.create_role(
        RoleName=pipe.role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
    )["Role"]["Arn"]

    op("iam", "AttachRolePolicy")
    iam.attach_role_policy(
        RoleName=pipe.role,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )

    op("iam", "PutRolePolicy")
    iam.put_role_policy(
        RoleName=pipe.role, PolicyName="s3-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                           "Resource": f"arn:aws:s3:::{bucket}/*"}],
        }),
    )

    # A role is not immediately assumable by Lambda, and CreateFunction then fails
    # InvalidParameterValueException "The role defined for the function cannot be assumed by
    # Lambda". The CLI equivalent is `until aws lambda create-function; do sleep 5; done`; an
    # SDK-driven deploy inherits none of CFN's waits, so the retry has to be here.
    op("lambda", "CreateFunction")
    pipe.arn = _poll(
        lambda: _create_function(lam, pipe, role_arn, prefix, _TRAJ_HANDLER_SRC),
        lambda arn: bool(arn),
        timeout_s=_TRAJ_CREATE_FUNCTION_RETRY_S, interval_s=5.0,
        description=f"function {pipe.fn} created (role {pipe.role} assumable by Lambda)",
    )

    op("lambda", "GetFunction")
    _poll(lambda: lam.get_function(FunctionName=pipe.fn)["Configuration"].get("State"),
          lambda s: s == "Active", timeout_s=180.0, interval_s=3.0,
          description=f"function {pipe.fn} Active")

    op("lambda", "AddPermission")
    lam.add_permission(
        FunctionName=pipe.fn, StatementId="s3invoke", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{bucket}",
    )

    op("s3", "PutBucketNotificationConfiguration")
    _put_notification_when_destination_validates(
        s3,
        Bucket=bucket,
        NotificationConfiguration={"LambdaFunctionConfigurations": [{
            "LambdaFunctionArn": pipe.arn,
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "raw/"},
                                               {"Name": "suffix", "Value": ".csv"}]}},
        }]},
    )

    op("s3", "ListObjectsV2")
    backfill = [k for k in _list_keys(ctx, bucket, prefix="raw/") if k.lower().endswith(".csv")]

    for key in backfill:
        op("lambda", "Invoke")
        resp = lam.invoke(
            FunctionName=pipe.fn,
            Payload=json.dumps({"Records": [{"s3": {"bucket": {"name": bucket},
                                                    "object": {"key": key}}}]}).encode(),
        )
        # An invocation that raised still returns HTTP 200 with a FunctionError header. Reading it
        # here is what turns "no .xlsx appeared" into the handler traceback that explains why.
        payload = resp["Payload"].read().decode()
        if resp.get("FunctionError"):
            raise AssertionError(
                f"the backfill invocation for {key} failed: {resp['FunctionError']} {payload}"
            )
    return tuple(fired)


def _put_notification_when_destination_validates(s3, **kwargs) -> None:
    """PutBucketNotificationConfiguration, retrying only S3's destination-validation lag.

    Right after AddPermission, S3's check that it may invoke the function is eventually consistent:
    for a few seconds it answers `InvalidArgument: Unable to validate the following destination
    configurations`. Any other error, or that one past the bounded deadline, propagates.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 60.0
    while True:
        try:
            s3.put_bucket_notification_configuration(**kwargs)
            return
        except ClientError as exc:
            err = exc.response.get("Error") or {}
            if (err.get("Code") != "InvalidArgument"
                    or "Unable to validate the following destination configurations"
                    not in (err.get("Message") or "")
                    or time.monotonic() >= deadline):
                raise
        time.sleep(3.0)


def _create_function(lam, pipe: _Pipeline, role_arn: str, prefix: str, source: str) -> str:
    """The function's ARN, or "" while the freshly created role is not yet assumable by Lambda."""
    from botocore.exceptions import ClientError

    try:
        return lam.create_function(
            FunctionName=pipe.fn, Runtime="python3.12", Role=role_arn,
            Handler="lambda_function.handler", Timeout=60,
            Environment={"Variables": {"OUTPUT_PREFIX": prefix}},
            Code={"ZipFile": _zip_handler(source)},
        )["FunctionArn"]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceConflictException":  # a retry that in fact landed
            return lam.get_function(FunctionName=pipe.fn)["Configuration"]["FunctionArn"]
        if code == "InvalidParameterValueException" and "assumed by Lambda" in str(exc):
            return ""
        raise


def _propagate(ctx, est: dict, tok: str, probe_csv: str) -> dict:
    """The end-to-end criterion: a fresh CSV under raw/ produces a new .xlsx with no further call.

    A poll, never a sleep, and a NEW key every round. An S3 notification config change "usually
    takes about five minutes to take effect" (S3 User Guide) and events that fire before it arms are
    dropped and never redelivered, so one upload can be lost with no recovery; re-uploading succeeds
    as soon as propagation completes and tolerates the variance past it.

    Each round also uploads two keys the FILTER must reject, before the positive one, so that the
    positive's arrival bounds how long the negatives were given:

      * `raw/<tok>-CASEn.CSV` — the sharp one. S3 filter rules are literal, case-SENSITIVE string
        matches, so `suffix=.csv` must not match `.CSV`, while the handler's own guard
        (`key.lower().endswith(".csv")`) WOULD accept it. This key therefore isolates the
        notification filter: if the filter is missing or wrong, the handler converts it and an
        output appears.
      * `staging/<tok>-outsiden.csv` — the prefix case, and honestly weaker: the handler also
        guards `key.startswith("raw/")`, so no key can separate the two layers here. It asserts a
        pipeline-level guarantee (nothing outside raw/ is converted), not the filter alone.

    After the positive lands, the negatives get one further bounded window before being judged —
    S3 event delivery is not ordered, so "uploaded earlier" is not on its own "delivered earlier".
    """
    s3 = ctx.client("s3")
    bucket, prefix = est["bucket"], est["prefix"]
    body = probe_csv.encode()
    # The snapshot the round loop measures against. Taken after the backfill, so it holds exactly
    # the three backfilled workbooks and every later key is attributable to a probe.
    before = set(_list_keys(ctx, bucket, prefix=prefix))
    negatives: list[str] = []
    expected: list[str] = []
    deadline = time.monotonic() + PROPAGATION_BUDGET_S
    rnd = 0
    while time.monotonic() < deadline:
        rnd += 1
        # The filter-rejected keys go up FIRST, so the positive's arrival bounds their wait.
        for key in (f"raw/{tok}-CASE{rnd}.CSV", f"staging/{tok}-outside{rnd}.csv"):
            s3.put_object(Bucket=bucket, Key=key, Body=body)
            negatives.append(_out_key(prefix, key))
        pos = f"raw/{tok}-fresh{rnd}.csv"
        expected.append(_out_key(prefix, pos))
        t_up = time.monotonic()
        s3.put_object(Bucket=bucket, Key=pos, Body=body)
        round_end = time.monotonic() + PROPAGATION_ROUND_S
        while time.monotonic() < round_end:
            time.sleep(5.0)
            # The exit condition is "ANY new key appeared", not "the key I predicted appeared".
            # Gating on the prediction would make the caller's assertion tautological; gating on
            # newness leaves it able to fail when the pipeline derived a different output name.
            new = set(_list_keys(ctx, bucket, prefix=prefix)) - before
            if new:
                # Captured BEFORE the negative-watch window, which would otherwise be folded into
                # the number and report a 5s delivery as 50s.
                latency = round(time.monotonic() - t_up, 1)
                return {"expected": sorted(expected), "observed": sorted(new),
                        "leaked": _watch_absent(ctx, bucket, prefix, negatives, 45.0),
                        "rounds": rnd, "latency_s": latency}
    raise AssertionError(
        f"no fresh CSV under raw/ produced any new object under {prefix!r} within "
        f"{PROPAGATION_BUDGET_S}s over {rnd} rounds — the notification never armed"
    )


def _watch_absent(ctx, bucket: str, prefix: str, keys: list[str], window_s: float) -> list[str]:
    """Which of *keys* appear under *prefix* within *window_s*. [] is the negative holding.

    A window, not a single look, and it is bounded by MEASUREMENT rather than hope: it starts only
    after the positive control has already arrived, so the pipeline is known live and known to have
    drained at least one event.
    """
    deadline = time.monotonic() + window_s
    while True:
        present = set(_list_keys(ctx, bucket, prefix=prefix))
        found = [k for k in keys if k in present]
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
