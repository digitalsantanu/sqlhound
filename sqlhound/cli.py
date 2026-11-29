"""Command line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from . import __version__
from .chain import available as chain_available, build_command, run as chain_run
from .core.client import BudgetExhausted, Client
from .core.request import HttpRequest, filter_points, injection_points, parse_raw_request, request_from_url
from .core.session import LoginFlow, load_cookies, login, save_cookies
from .detect.engine import Scanner
from .detect.models import Finding
from .discovery import crawl as crawl_module
from .discovery import graphql as graphql_module
from .discovery import openapi as openapi_module
from .payloads.mutate import ORDERED as MUTATION_LIST
from .report import output as report_output

LOOPBACK = ("localhost", "127.0.0.1", "::1", "0.0.0.0")

BANNER = "sqlhound %s - SQL injection detection with statistical confirmation" % __version__


def _log(quiet: bool):
    def emit(message: str) -> None:
        if not quiet:
            print(message)
    return emit


def _parse_headers(values: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for value in values:
        name, sep, content = value.partition(":")
        if not sep:
            raise SystemExit("bad header (expected 'Name: value'): %s" % value)
        headers[name.strip()] = content.strip()
    return headers


def _build_client(args) -> Client:
    return Client(
        timeout=args.timeout,
        rate=args.rate,
        max_requests=args.max_requests,
        insecure=getattr(args, "insecure", False),
        proxy=getattr(args, "proxy", None),
    )


def _parse_pairs(values: List[str]) -> Dict[str, str]:
    pairs: Dict[str, str] = {}
    for value in values or []:
        name, sep, content = value.partition("=")
        if not sep:
            raise SystemExit("bad --login-data (expected name=value): %s" % value)
        pairs[name.strip()] = content
    return pairs


def _apply_session(args, client: Client) -> None:
    if getattr(args, "session_load", None):
        count = load_cookies(client, args.session_load)
        print("[i] loaded %d cookie(s) from %s" % (count, args.session_load))
    if getattr(args, "login_url", None):
        flow = LoginFlow(
            args.login_url,
            _parse_pairs(args.login_data),
            token_field=args.login_token_field,
            token_regex=args.login_token_regex,
        )
        response = login(client, flow)
        print("[i] login %s -> %d %s (%d cookies)" % (
            flow.url, response.status_code, response.url, len(client.session.cookies)))
    if getattr(args, "session_save", None):
        count = save_cookies(client, args.session_save)
        print("[i] saved %d cookie(s) to %s" % (count, args.session_save))


def _build_scanner(args, client: Client) -> Scanner:
    return Scanner(
        client,
        techniques=args.technique,
        level=args.level,
        risk=args.risk,
        waf_mode=args.waf,
        dbms=args.dbms,
        stop_on_first=not args.all_techniques,
        delay=args.delay,
        log=_log(args.quiet),
    )


def _request_from_args(args) -> HttpRequest:
    if args.request:
        with open(args.request, "r", encoding="utf-8", errors="replace") as handle:
            request = parse_raw_request(handle.read())
    elif args.url:
        request = request_from_url(args.url, method=args.method, data=args.data)
    else:
        raise SystemExit("either -u/--url or -r/--request is required")
    for name, value in _parse_headers(args.header or []).items():
        request.headers[name] = value
    if args.cookie:
        request.headers["Cookie"] = args.cookie
    return request


def _load_targets(path: str) -> List[HttpRequest]:
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    entries = payload.get("targets", []) if isinstance(payload, dict) else payload
    requests: List[HttpRequest] = []
    for entry in entries:
        if isinstance(entry, str):
            requests.append(HttpRequest("GET", entry))
            continue
        requests.append(HttpRequest(
            (entry.get("method") or "GET").upper(),
            entry["url"],
            dict(entry.get("headers") or {}),
            entry.get("body"),
            entry.get("template_mode") or "raw",
        ))
    return requests


def _warn_if_public(requests: List[HttpRequest]) -> None:
    for request in requests:
        host = (urlsplit(request.url).hostname or "").lower()
        if host and host not in LOOPBACK and not host.endswith(".local"):
            print("[!] target %s is not loopback: only scan systems you are authorized to test" % host)
            return


def command_scan(args) -> int:
    print(BANNER)
    client = _build_client(args)
    _apply_session(args, client)
    scanner = _build_scanner(args, client)

    if args.targets:
        targets = _load_targets(args.targets)
    else:
        targets = [_request_from_args(args)]

    _warn_if_public(targets)

    findings: List[Finding] = []
    scans: List[tuple] = []
    for request in targets:
        points = filter_points(injection_points(request), args.level)
        if args.param:
            wanted = set(args.param)
            points = [point for point in points if point.name in wanted]
        if not points:
            print("[i] no injection points in %s" % request.summary())
            continue
        print("[*] %s (%d points, %d requests used)" % (request.summary(), len(points), client.requests_made))
        started = time.time()
        try:
            request_findings = scanner.scan(request, points)
        except BudgetExhausted as exc:
            print("[!] %s" % exc)
            break
        findings.extend(request_findings)
        scans.append((request, request_findings, time.time() - started))

    print("")
    if findings:
        print("[+] %d finding(s) confirmed:" % len(findings))
        for finding in findings:
            print("    " + finding.line())
            print("      payload: %s" % finding.payload)
    else:
        print("[-] no SQL injection confirmed (%d requests)" % client.requests_made)

    report = report_output.build_report(
        findings, target=targets[0].url if targets else "", requests=client.requests_made,
        meta={"techniques": args.technique, "level": args.level, "risk": args.risk, "waf": args.waf},
    )
    if args.output:
        print("[i] json report: %s" % report_output.write_json(report, args.output))
    if args.sarif:
        print("[i] sarif report: %s" % report_output.write_sarif(findings, args.sarif))
    if args.markdown:
        print("[i] markdown report: %s" % report_output.write_markdown(report, args.markdown))

    meta_runs: List[Dict] = []
    if args.meta and scans:
        from .meta import run_meta, write_meta
        tools = [name.strip() for name in args.meta_tools.split(",") if name.strip()]
        print("[i] meta mode: sqlhound first, then %s (authorized targets only)" % ", ".join(tools))
        for request, request_findings, seconds in scans:
            print("[meta] target %s" % request.summary())
            meta_runs.append(run_meta(request, request_findings, seconds=seconds,
                                      tools=tools, timeout=args.meta_timeout,
                                      params=args.param,
                                      cookies=dict(client.session.cookies)))
        if args.meta_json:
            print("[i] meta report: %s" % write_meta(meta_runs, args.meta_json))

    if args.chain and findings:
        tools = chain_available()
        if not tools.get(args.chain):
            print("[!] %s not found on PATH; install it to chain exploitation" % args.chain)
        else:
            for finding in findings:
                command = build_command(args.chain, finding)
                if not command:
                    print("[!] cannot chain %s for %s point" % (args.chain, finding.point_kind))
                    continue
                print("[i] chain: %s" % " ".join(command))
                if args.chain_run:
                    chain_run(command, timeout=args.chain_timeout)

    meta_detected = any(run.get("detected") for meta in meta_runs
                        for run in meta.get("tools", {}).values())
    return 1 if (findings or meta_detected) else 0


def _serialize(request: HttpRequest) -> Dict:
    return {
        "method": request.method,
        "url": request.url,
        "headers": request.headers,
        "body": request.body,
        "template_mode": request.template_mode,
    }


def command_discover(args) -> int:
    print(BANNER)
    client = _build_client(args)
    headers = _parse_headers(args.header or [])
    requests: List[HttpRequest] = []

    if args.openapi:
        spec = openapi_module.load_spec(args.openapi)
        requests = openapi_module.requests_from_openapi(spec, base_url=args.url)
    elif args.graphql:
        schema = graphql_module.fetch_schema(client, args.graphql, headers)
        if not schema:
            print("[!] GraphQL introspection failed (disabled or requires auth)")
            return 2
        requests = graphql_module.requests_from_schema(schema, args.graphql, headers)
    if args.crawl or not requests:
        if not args.url:
            print("[!] --url is required to crawl")
            return 2
        requests.extend(crawl_module.crawl(client, args.url, max_pages=args.max_pages))

    if not requests:
        print("[-] no candidate requests discovered")
        return 2

    print("[+] %d candidate request(s)" % len(requests))
    for request in requests[:20]:
        print("    %s %s" % (request.method, request.url))
    if len(requests) > 20:
        print("    ... %d more" % (len(requests) - 20))

    if args.output:
        directory = os.path.dirname(os.path.abspath(args.output))
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump({"targets": [_serialize(request) for request in requests]}, handle, indent=2)
        print("[i] targets written to %s" % args.output)

    if args.scan:
        scanner = _build_scanner(args, client)
        findings: List[Finding] = []
        for request in requests:
            # discovery enumerated these points explicitly (including header and
            # cookie parameters), so level filtering must not drop them here
            findings.extend(scanner.scan(request, injection_points(request)))
        for finding in findings:
            print(finding.line())
        return 1 if findings else 0
    return 0


def command_retest(args) -> int:
    old = report_output.load_json(args.baseline)
    new = report_output.load_json(args.current)
    diff = report_output.compare(old, new)
    summary = diff["summary"]
    print("new: %d  fixed: %d  still vulnerable: %d" % (
        summary["new"], summary["fixed"], summary["still_vulnerable"]))
    for finding in diff["new"]:
        print("[NEW] %s %s (%s)" % (finding["technique"], finding["url"], finding["point_name"]))
    for finding in diff["fixed"]:
        print("[FIXED] %s %s (%s)" % (finding["technique"], finding["url"], finding["point_name"]))
    for finding in diff["still_vulnerable"]:
        print("[STILL] %s %s (%s)" % (finding["technique"], finding["url"], finding["point_name"]))
    if args.output:
        report_output.write_json(diff, args.output)
        print("[i] diff written to %s" % args.output)
    return 1 if (summary["new"] or summary["still_vulnerable"]) else 0


def command_mutators(args) -> int:
    print("composable mutations (applied in order, left to right):")
    for mutation in MUTATION_LIST:
        print("  %-8s cost %d  %s" % (mutation.name, mutation.cost, mutation.doc))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sqlhound", description=BANNER)
    parser.add_argument("--version", action="version", version="sqlhound " + __version__)
    subparsers = parser.add_subparsers(dest="command")

    def add_scan_options(target: argparse.ArgumentParser) -> None:
        target.add_argument("--technique", default="BTEU", help="E/B/T/U (default BTEU)")
        target.add_argument("--level", type=int, default=1, choices=[1, 2, 3])
        target.add_argument("--risk", type=int, default=1, choices=[1, 2, 3])
        target.add_argument("--waf", default="auto", help="auto|off|force|<vendor name>")
        target.add_argument("--dbms", default="auto")
        target.add_argument("--delay", type=int, default=3, help="time-blind delay in seconds")
        target.add_argument("--timeout", type=float, default=15.0)
        target.add_argument("--rate", type=float, default=10.0, help="requests per second")
        target.add_argument("--max-requests", type=int, default=4000)
        target.add_argument("--proxy")
        target.add_argument("--insecure", action="store_true")
        target.add_argument("--quiet", action="store_true")
        target.add_argument("--all-techniques", action="store_true",
                            help="keep testing after the first confirmed technique")

    scan = subparsers.add_parser("scan", help="scan a request")
    scan.add_argument("-u", "--url")
    scan.add_argument("-r", "--request", help="raw request file")
    scan.add_argument("--data")
    scan.add_argument("-X", "--method", default="GET")
    scan.add_argument("-H", "--header", action="append", default=[])
    scan.add_argument("--cookie")
    scan.add_argument("--param", action="append", default=[], help="restrict to parameter names")
    scan.add_argument("--targets", help="JSON target list from 'sqlhound discover'")
    scan.add_argument("--output", help="write JSON report")
    scan.add_argument("--sarif", help="write SARIF 2.1.0 report")
    scan.add_argument("--markdown", help="write Markdown report")
    scan.add_argument("--login-url", help="login form URL; GET it for a CSRF token, then POST")
    scan.add_argument("--login-data", action="append", default=[], metavar="NAME=VALUE",
                      help="credential field (repeatable)")
    scan.add_argument("--login-token-field", default="user_token")
    scan.add_argument("--login-token-regex", help="explicit regex with one capture group")
    scan.add_argument("--session-load", help="JSON cookie file to restore")
    scan.add_argument("--session-save", help="write cookies to this JSON file after login")
    scan.add_argument("--chain", choices=["sqlmap", "ghauri"])
    scan.add_argument("--chain-run", action="store_true")
    scan.add_argument("--chain-timeout", type=int, default=300)
    scan.add_argument("--meta", action="store_true",
                      help="also run sqlmap and ghauri, then merge findings (authorized targets only)")
    scan.add_argument("--meta-tools", default="sqlmap,ghauri",
                      help="comma separated external scanners (default sqlmap,ghauri)")
    scan.add_argument("--meta-timeout", type=int, default=300,
                      help="per-tool timeout in seconds (default 300)")
    scan.add_argument("--meta-json", help="write the merged meta report to JSON")
    add_scan_options(scan)
    scan.set_defaults(func=command_scan)

    discover = subparsers.add_parser("discover", help="build target requests from specs/crawls")
    discover.add_argument("-u", "--url")
    discover.add_argument("--openapi", help="OpenAPI/Swagger JSON or YAML")
    discover.add_argument("--graphql", help="GraphQL endpoint URL")
    discover.add_argument("--crawl", action="store_true", help="crawl HTML forms and links")
    discover.add_argument("--max-pages", type=int, default=10)
    discover.add_argument("-H", "--header", action="append", default=[])
    discover.add_argument("--output", help="write targets JSON")
    discover.add_argument("--scan", action="store_true", help="scan the discovered targets")
    discover.add_argument("--shell", action="store_true", help=argparse.SUPPRESS)
    add_scan_options(discover)
    discover.set_defaults(func=command_discover)

    retest = subparsers.add_parser("retest", help="compare two JSON reports")
    retest.add_argument("baseline")
    retest.add_argument("current")
    retest.add_argument("--output")
    retest.set_defaults(func=command_retest)

    mutators = subparsers.add_parser("mutators", help="list mutation primitives")
    mutators.set_defaults(func=command_mutators)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        return 130
    except BudgetExhausted as exc:
        print("[!] %s" % exc)
        return 2
