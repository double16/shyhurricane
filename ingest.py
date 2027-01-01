#!/usr/bin/env python3
import argparse
import json
import sys
from typing import Optional

import requests

from shyhurricane.burp_issues_xml import burp_xml_records
from shyhurricane.http_csv import http_csv_generator

# Single connect+read bound for the health probe and every POST. The server
# only queues submissions, so 30 seconds is generous for a local ingest
# batch while still bounding a stalled server.
REQUEST_TIMEOUT_SECONDS = 30


def _post(index_url: str, payload: str, url: str, content_type: Optional[str] = None) -> bool:
    try:
        headers = dict()
        if content_type:
            headers["Content-Type"] = content_type
        requests.post(
            index_url, data=payload, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS
        ).raise_for_status()
        action = "finding" if index_url.endswith("/findings") else "indexing"
        print(f"[✔] Queued for {action}: {url}", file=sys.stderr)
        return True
    except Exception as error:
        print(f"[✘] Error: {url}, {error}", file=sys.stderr)
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Queue request-responses for indexing.")
    parser.add_argument("--mcp-url", default="http://127.0.0.1:8000/", required=True,
                        help="URL for the MCP server, i.e. http://127.0.0.1:8000/")
    parser.add_argument("--katana", action="store_true", help="Read katana jsonl")
    parser.add_argument(
        "--csv", action="store_true",
        help="Read Burp Logger++ CSV (fields: Request.AsBase64, Request.Time, Request.URL, Response.AsBase64)",
    )
    parser.add_argument("--burp-xml", action="store_true", help="Read Burp Suite request/response or issues XML export")
    args = parser.parse_args(argv)
    if not args.katana and not args.csv and not args.burp_xml:
        parser.error("You need to specify --katana, --csv or --burp-xml")
    if args.burp_xml and (args.katana or args.csv):
        parser.error("--burp-xml cannot be combined with --katana or --csv")
    index_url = args.mcp_url.rstrip("/") + "/index"
    findings_url = args.mcp_url.rstrip("/") + "/findings"
    health_url = args.mcp_url.rstrip("/") + "/health"
    try:
        requests.get(health_url, timeout=REQUEST_TIMEOUT_SECONDS).raise_for_status()
        print(f"[✔] {health_url} verified", file=sys.stderr)
    except Exception as error:
        print(f"[✘] Error: {health_url}, {error}", file=sys.stderr)
        return 1

    succeeded = 0
    failures = 0

    if args.katana:
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
            except Exception as error:
                print(f"[✘] Skipping malformed katana line: {error}", file=sys.stderr)
                failures += 1
                continue
            try:
                if isinstance(payload, dict) and "request" in payload:
                    url = str(payload.get("request", {}).get("endpoint"))
                    if _post(index_url, line.strip(), url):
                        succeeded += 1
                    else:
                        failures += 1
                elif isinstance(payload, dict) and "target" in payload and "title" in payload and "markdown" in payload:
                    if _post(findings_url, line.strip(), payload["target"], "application/json"):
                        succeeded += 1
                    else:
                        failures += 1
                else:
                    print(f"[✘] Skipping unrecognized katana line: {line.strip()}", file=sys.stderr)
                    failures += 1
            except Exception as error:
                print(f"[✘] Skipping katana line: {error}", file=sys.stderr)
                failures += 1
    else:
        try:
            records = (
                burp_xml_records(sys.stdin.buffer) if args.burp_xml else
                (("exchange", record) for record in http_csv_generator(sys.stdin))
            )
            for kind, record in records:
                if kind == "finding":
                    if _post(findings_url, json.dumps(record), record["target"], "application/json"):
                        succeeded += 1
                    else:
                        failures += 1
                else:
                    if _post(index_url, record.to_katana(), record.url):
                        succeeded += 1
                    else:
                        failures += 1
        except Exception as error:
            print(f"[✘] Error reading input: {error}", file=sys.stderr)
            return 1

    if failures:
        print(
            f"[✘] Ingestion incomplete: {succeeded} succeeded, {failures} failed or skipped.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
