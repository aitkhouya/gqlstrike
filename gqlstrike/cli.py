"""Rich CLI for GQLStrike (Click + Rich)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.logging import RichHandler
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from gqlstrike import __version__
from gqlstrike.core.ai_reporter import generate_ai_markdown, template_markdown_report
from gqlstrike.core.analyzer import aggregate_findings, analyze_graphql_errors, analyze_introspection_exposed, analyze_suggestions_enabled, build_finding
from gqlstrike.core.fuzzer import load_idor_values, mutation_fields_from_summary, run_fuzz_campaign
from gqlstrike.core.introspection import fetch_robots_respect, run_introspection, summarize_schema_for_fuzzer
from gqlstrike.output.reporter import export_json, export_markdown
from gqlstrike.output.authz_reporter import export_authz_json, export_authz_markdown, export_authz_sarif
from gqlstrike.types import Finding, Identity
from gqlstrike.core.identity import parse_identity_option, make_anonymous
from gqlstrike.core.authz import run_authz

console = Console(stderr=True)

DISCLAIMER = (
    "GQLStrike is for authorized security testing only. "
    "Use only on systems you own or have explicit written permission to assess. "
    "Unauthorized scanning may be illegal."
)


def _parse_headers(header_strings: tuple[str, ...]) -> dict[str, str]:
    out: dict[str, str] = {}
    for h in header_strings:
        if ":" not in h:
            continue
        name, _, val = h.partition(":")
        out[name.strip()] = val.strip()
    return out


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, rich_tracebacks=True, show_path=False)],
    )
    if not verbose:
        logging.getLogger("httpx").setLevel(logging.WARNING)


@click.group()
@click.version_option(version=__version__, prog_name="gqlstrike")
def main() -> None:
    """GQLStrike — GraphQL security auditing with AI-assisted reporting."""
    pass


@main.command("scan")
@click.option("--url", required=True, type=str, help="GraphQL HTTP endpoint URL.")
@click.option(
    "--headers",
    multiple=True,
    default=(),
    help='HTTP headers, e.g. --headers "Authorization: Bearer TOKEN"',
)
@click.option(
    "--wordlist",
    type=click.Path(path_type=Path, exists=True),
    default=None,
    help="Custom JSON wordlist for IDOR values (same shape as payloads/idor.json).",
)
@click.option(
    "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Output Markdown report path (default: gqlstrike-report.md).",
)
@click.option(
    "--json-out",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional JSON export path for findings.",
)
@click.option(
    "--proxy",
    type=str,
    default=None,
    help="HTTP proxy (e.g. http://127.0.0.1:8080 for Burp Suite).",
)
@click.option(
    "--delay",
    type=float,
    default=0.0,
    show_default=True,
    help="Delay in seconds between requests (rate limiting).",
)
@click.option(
    "--respect-robots/--no-respect-robots",
    default=False,
    help="If set, fetch robots.txt and skip scan when path is disallowed.",
)
@click.option(
    "--ollama-url",
    default="http://localhost:11434/api/generate",
    show_default=True,
    help="Ollama generate API URL.",
)
@click.option(
    "--ollama-model",
    default="qwen2.5-coder:7b",
    show_default=True,
    help="Ollama model name.",
)
@click.option(
    "--no-ai",
    is_flag=True,
    help="Skip Ollama and use template Markdown only.",
)
@click.option("--verbose", "-v", is_flag=True, help="Debug logging.")
def scan(
    url: str,
    headers: tuple[str, ...],
    wordlist: Path | None,
    output: Path | None,
    json_out: Path | None,
    proxy: str | None,
    delay: float,
    respect_robots: bool,
    ollama_url: str,
    ollama_model: str,
    no_ai: bool,
    verbose: bool,
) -> None:
    """Run introspection, fuzzing, analysis, and optional AI report generation."""
    _setup_logging(verbose)
    console.print(Panel.fit(DISCLAIMER, title="Disclaimer", border_style="yellow"))
    if respect_robots:
        allowed, msg = asyncio.run(fetch_robots_respect(url, proxy=proxy))
        console.print(f"[cyan]robots.txt:[/cyan] {msg}")
        if not allowed:
            console.print("[red]Aborting: robots.txt disallows this target path.[/red]")
            raise SystemExit(2)

    hdrs = _parse_headers(headers)
    out_md = output or Path("gqlstrike-report.md")
    pkg_payloads = Path(__file__).resolve().parent / "payloads"

    async def pipeline() -> tuple[list[Finding], str, str]:
        async def on_progress(msg: str) -> None:
            logging.debug("fuzz progress: %s", msg)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TimeElapsedColumn(),
            console=console,
        ) as prog:
            t1 = prog.add_task("[cyan]Introspection…", total=None)
            intro = await run_introspection(url, hdrs, proxy=proxy)
            prog.update(t1, completed=1, total=1)

            schema = intro.get("schema") or {}
            method = intro.get("method", "unknown")
            summary = summarize_schema_for_fuzzer(schema)
            mut_fields = mutation_fields_from_summary(summary)

            if intro.get("method") == "suggestion_enumeration" and not mut_fields:
                console.print(
                    "[yellow]Limited schema data; fuzzing will use harvested field names only.[/yellow]"
                )

            findings: list[Finding] = []

            intro_enabled = bool(intro.get("success")) and intro.get("method") in (
                "introspection",
                "partial",
            )
            findings.extend(analyze_introspection_exposed(intro_enabled))
            findings.extend(
                analyze_suggestions_enabled(
                    introspection_enabled=intro_enabled,
                    method=str(intro.get("method") or ""),
                    suggested_fields=list(intro.get("discovered_fields") or []),
                )
            )

            raw = intro.get("raw_response")
            if isinstance(raw, dict) and isinstance(raw.get("errors"), list):
                errs = [e for e in raw["errors"] if isinstance(e, dict)]
                for v in analyze_graphql_errors(errs):
                    findings.append(
                        build_finding(
                            title=f"Verbose GraphQL error: {v['label']}",
                            category="information_disclosure",
                            description="Error message may expose implementation details.",
                            evidence=json.dumps(v)[:4000],
                            remediation="Return generic errors to clients; log server-side.",
                            modifiers={"verbose_error": True},
                            owasp="API8:2023 — Security Misconfiguration",
                        )
                    )

            idor_vals = load_idor_values(wordlist, pkg_payloads)

            t2 = prog.add_task("[cyan]Fuzzing…", total=None)
            fuzz_findings = await run_fuzz_campaign(
                url,
                hdrs,
                mut_fields,
                idor_values=idor_vals,
                delay_s=delay,
                proxy=proxy,
                progress_cb=on_progress,
            )
            prog.update(t2, completed=1, total=1)
            findings.extend(fuzz_findings)

            merged = aggregate_findings(findings)

            meta: dict[str, Any] = {
                "url": url,
                "introspection_method": method,
                "mutation_fields_count": len(mut_fields),
                "graphql_errors": intro.get("errors", []),
            }

            if no_ai:
                md = template_markdown_report(merged, url)
            else:
                t3 = prog.add_task("[cyan]AI report…", total=None)
                md = await generate_ai_markdown(
                    merged,
                    url,
                    ollama_url=ollama_url,
                    model=ollama_model,
                )
                prog.update(t3, completed=1, total=1)

            return merged, json.dumps(meta), md

    try:
        findings_list, meta_json, report_md = asyncio.run(pipeline())
    except KeyboardInterrupt:
        console.print("[red]Interrupted.[/red]")
        raise SystemExit(130)

    meta = json.loads(meta_json)

    export_markdown(report_md, out_md, findings=findings_list)
    if json_out:
        export_json(findings_list, json_out, metadata=meta)

    table = Table(title="GQLStrike findings", show_lines=True)
    table.add_column("Severity", style="bold")
    table.add_column("CVSS", justify="right")
    table.add_column("Title")

    sev_colors = {
        "CRITICAL": "red",
        "HIGH": "orange1",
        "MEDIUM": "yellow",
        "LOW": "green",
        "INFO": "cyan",
    }
    for f in findings_list:
        color = sev_colors.get(f["severity"], "white")
        table.add_row(
            f"[{color}]{f['severity']}[/{color}]",
            f"{f['cvss_score']:.1f}",
            f["title"],
        )
    console.print(table)
    console.print(f"[green]Wrote[/green] {out_md.resolve()}")
    if json_out:
        console.print(f"[green]Wrote[/green] {json_out.resolve()}")


@main.command("authz")
@click.option("--url", required=True, type=str, help="GraphQL HTTP endpoint URL.")
@click.option(
    "--identity",
    "identities",
    multiple=True,
    help='Named identity: name=Header: value  (repeatable). Example: --identity alice="Authorization: Bearer TOKEN"',
)
@click.option(
    "--auth-a",
    default=None,
    help='Legacy shorthand for identity A (Header: value). Implies name "a".',
)
@click.option(
    "--auth-b",
    default=None,
    help='Legacy shorthand for identity B (Header: value). Implies name "b".',
)
@click.option(
    "--anon/--no-anon",
    default=True,
    show_default=True,
    help="Replay probes without credentials to detect public objects.",
)
@click.option(
    "--headers",
    multiple=True,
    default=(),
    help='Shared HTTP headers for all identities.',
)
@click.option(
    "--schema",
    type=click.Path(path_type=Path, exists=True),
    default=None,
    help="Optional SDL (.graphql) or introspection JSON file.",
)
@click.option(
    "--max-depth",
    type=int,
    default=3,
    show_default=True,
    help="Max nested path depth when walking the schema graph.",
)
@click.option(
    "--sensitive-fields",
    default=None,
    help="Comma-separated extra sensitive field names (email, iban, …).",
)
@click.option(
    "--seed-ids",
    multiple=True,
    default=(),
    help='Seed object ids for nested paths: Type=id (repeatable). Example: --seed-ids Organization=10',
)
@click.option(
    "--allow-writes/--no-allow-writes",
    default=False,
    show_default=True,
    help="Opt-in: run mutation checks (mass assignment / BFLA). OFF by default. Mutates the target.",
)
@click.option(
    "--mutation",
    "mutations",
    multiple=True,
    default=(),
    help="Allowlisted mutation field name (repeatable). Required with --allow-writes.",
)
@click.option(
    "--readonly-identity",
    multiple=True,
    default=(),
    help="Mark a named --identity as read-only for BFLA write tests (repeatable).",
)
@click.option(
    "--output",
    type=click.Path(path_type=Path),
    default=None,
    help="Markdown report path (default: gqlstrike-authz.md).",
)
@click.option(
    "--json-out",
    type=click.Path(path_type=Path),
    default=None,
    help="JSON export path (default: gqlstrike-authz.json).",
)
@click.option(
    "--sarif-out",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional SARIF 2.1.0 export path.",
)
@click.option(
    "--proxy",
    type=str,
    default=None,
    help="HTTP proxy (e.g. http://127.0.0.1:8080).",
)
@click.option(
    "--delay",
    type=float,
    default=0.0,
    show_default=True,
    help="Delay in seconds between requests.",
)
@click.option("--verbose", "-v", is_flag=True, help="Debug logging.")
def authz(
    url: str,
    identities: tuple[str, ...],
    auth_a: str | None,
    auth_b: str | None,
    anon: bool,
    headers: tuple[str, ...],
    schema: Path | None,
    max_depth: int,
    sensitive_fields: str | None,
    seed_ids: tuple[str, ...],
    allow_writes: bool,
    mutations: tuple[str, ...],
    readonly_identity: tuple[str, ...],
    output: Path | None,
    json_out: Path | None,
    sarif_out: Path | None,
    proxy: str | None,
    delay: float,
    verbose: bool,
) -> None:
    """Multi-identity, multi-path GraphQL authorization testing (BOLA/BOPLA)."""
    _setup_logging(verbose)
    console.print(Panel.fit(DISCLAIMER, title="Disclaimer", border_style="yellow"))

    idents: list[Identity] = []
    for spec in identities:
        try:
            idents.append(parse_identity_option(spec))
        except ValueError as e:
            console.print(f"[red]Invalid --identity:[/red] {e}")
            raise SystemExit(2)
    if auth_a:
        try:
            idents.append(parse_identity_option(f"a={auth_a}"))
        except ValueError as e:
            console.print(f"[red]Invalid --auth-a:[/red] {e}")
            raise SystemExit(2)
    if auth_b:
        try:
            idents.append(parse_identity_option(f"b={auth_b}"))
        except ValueError as e:
            console.print(f"[red]Invalid --auth-b:[/red] {e}")
            raise SystemExit(2)
    by_name = {i["name"]: i for i in idents}
    idents = list(by_name.values())
    ro_names = {n.strip() for n in readonly_identity if n and n.strip()}
    unknown_ro = sorted(ro_names - {i["name"] for i in idents})
    if unknown_ro:
        console.print(
            f"[red]Unknown --readonly-identity:[/red] {', '.join(unknown_ro)} "
            "(must match a --identity name)."
        )
        raise SystemExit(2)
    for i in idents:
        if i["name"] in ro_names:
            i["readonly"] = True
    if allow_writes and not mutations:
        console.print(
            "[red]--allow-writes requires an explicit --mutation allowlist[/red] "
            "(example: --mutation updateProfile --mutation approveInvoice)."
        )
        raise SystemExit(2)
    if allow_writes:
        console.print(
            Panel.fit(
                "WRITE CHECKS ENABLED. gqlstrike will call the allowlisted mutations "
                "on the target and may change or delete data. Use only on systems you "
                "own or have explicit written permission to test. Prefer a disposable lab.",
                title="Write checks",
                border_style="red",
            )
        )
    if len(idents) < 2:
        console.print(
            "[red]Need at least two identities[/red] "
            "(use --identity twice, or --auth-a and --auth-b)."
        )
        raise SystemExit(2)

    common = _parse_headers(headers)
    sens = [s.strip() for s in sensitive_fields.split(",")] if sensitive_fields else None
    out_md = output or Path("gqlstrike-authz.md")
    out_json = json_out or Path("gqlstrike-authz.json")

    async def pipeline():
        intro_schema = None
        if schema is None:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
            ) as prog:
                t = prog.add_task("[cyan]Introspection…", total=None)
                intro = await run_introspection(url, {**common, **(idents[0].get("headers") or {})}, proxy=proxy)
                prog.update(t, completed=1)
            if not intro.get("schema"):
                console.print("[red]No schema available. Pass --schema SDL/JSON.[/red]")
                raise SystemExit(2)
            intro_schema = intro["schema"]
            if intro.get("method") == "suggestion_enumeration":
                console.print(
                    "[yellow]Schema from suggestions only — path graph will be limited. "
                    "Prefer --schema with a full SDL/introspection dump.[/yellow]"
                )

        async def on_progress(msg: str) -> None:
            logging.info("%s", msg)

        from gqlstrike.core.id_harvest import parse_seed_ids

        seeds = parse_seed_ids(list(seed_ids)) if seed_ids else None
        return await run_authz(
            url,
            idents,
            common_headers=common,
            introspection_schema=intro_schema,
            schema_path=schema,
            include_anonymous=anon,
            max_depth=max_depth,
            sensitive_fields=sens,
            seed_ids=seeds,
            allow_writes=allow_writes,
            allowed_mutations=list(mutations) if mutations else None,
            proxy=proxy,
            delay_s=delay,
            progress_cb=on_progress,
        )

    try:
        report = asyncio.run(pipeline())
    except KeyboardInterrupt:
        console.print("[red]Interrupted.[/red]")
        raise SystemExit(130)
    except Exception as e:
        logging.exception("authz failed")
        console.print(f"[red]authz failed:[/red] {e}")
        raise SystemExit(1)

    export_authz_markdown(report, out_md)
    export_authz_json(report, out_json)
    if sarif_out:
        export_authz_sarif(report, sarif_out)

    table = Table(title="GQLStrike authz findings", show_lines=True)
    table.add_column("Sev", style="bold")
    table.add_column("Cat")
    table.add_column("Path")
    table.add_column("Title")
    sev_colors = {
        "CRITICAL": "red",
        "HIGH": "orange1",
        "MEDIUM": "yellow",
        "LOW": "green",
        "INFO": "cyan",
    }
    shown = [f for f in report.findings if f.get("outcome") in {"LEAK_OBJECT", "LEAK_FIELD"} or f.get("category") in {"mass_assignment", "bfla"}]
    for f in shown:
        color = sev_colors.get(str(f.get("severity")), "white")
        table.add_row(
            f"[{color}]{f.get('severity')}[/{color}]",
            str(f.get("category")),
            str(f.get("path_kind")),
            str(f.get("title")),
        )
    if not shown:
        console.print("[green]No confirmed BOLA/BOPLA leaks in this run.[/green]")
    else:
        console.print(table)
    if report.coverage:
        console.print(f"[yellow]Coverage gaps:[/yellow] {len(report.coverage)} (see report)")
    console.print(f"[green]Wrote[/green] {out_md.resolve()}")
    console.print(f"[green]Wrote[/green] {out_json.resolve()}")
    if sarif_out:
        console.print(f"[green]Wrote[/green] {sarif_out.resolve()}")
