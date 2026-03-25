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
from gqlstrike.core.analyzer import aggregate_findings, analyze_graphql_errors, analyze_introspection_exposed, build_finding
from gqlstrike.core.fuzzer import load_idor_values, mutation_fields_from_summary, run_fuzz_campaign
from gqlstrike.core.introspection import fetch_robots_respect, run_introspection, summarize_schema_for_fuzzer
from gqlstrike.output.reporter import export_json, export_markdown
from gqlstrike.types import Finding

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

            # Introspection exposed
            intro_enabled = bool(intro.get("success")) and intro.get("method") in (
                "introspection",
                "partial",
            )
            findings.extend(analyze_introspection_exposed(intro_enabled))

            # GraphQL errors from introspection response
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
