from __future__ import annotations

import sys
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn

from .detector import Detection
from .reporter import (
    console,
    export_csv,
    export_json,
    print_detections_table,
    print_summary,
)
from .scanner import get_files, redact_file, scan_file, should_scan

app = typer.Typer(
    name="pan-hunter",
    help="Scan files and directories for exposed Primary Account Numbers (PANs).",
    add_completion=False,
)

err_console = Console(stderr=True)


class OutputMode(str, Enum):
    terminal = "terminal"
    json = "json"
    csv = "csv"


@app.command()
def main(
    path: Annotated[Path, typer.Argument(help="File or directory to scan.")],
    output: Annotated[
        OutputMode,
        typer.Option("--output", "-o", help="Output format."),
    ] = OutputMode.terminal,
    recursive: Annotated[
        bool,
        typer.Option("--recursive/--no-recursive", "-r/-R", help="Scan directories recursively."),
    ] = True,
    redact: Annotated[
        bool,
        typer.Option("--redact", help="Rewrite files replacing Luhn-valid PANs with masked versions."),
    ] = False,
    luhn_only: Annotated[
        bool,
        typer.Option("--luhn-only", help="Only report PANs that pass Luhn validation."),
    ] = False,
) -> None:
    """Scan PATH for exposed PANs (credit card numbers) and report findings."""
    if not path.exists():
        err_console.print(f"[red]Error:[/red] path does not exist: {path}")
        raise typer.Exit(code=1)

    if redact and output != OutputMode.terminal:
        err_console.print("[yellow]Warning:[/yellow] --redact modifies source files in place.")

    files = list(get_files(path, recursive=recursive))

    if not files:
        err_console.print("[yellow]No scannable files found.[/yellow]")
        raise typer.Exit()

    all_detections: list[Detection] = []

    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        console=err_console,
        transient=True,
    ) as progress:
        task = progress.add_task("Scanning…", total=len(files))
        for file_path in files:
            detections = scan_file(file_path)
            all_detections.extend(detections)
            progress.advance(task)

    if luhn_only:
        all_detections = [d for d in all_detections if d.luhn_valid]

    if redact:
        _do_redact(files, all_detections)

    if output == OutputMode.json:
        print(export_json(all_detections, len(files)))
    elif output == OutputMode.csv:
        print(export_csv(all_detections), end="")
    else:
        print_detections_table(all_detections)
        print_summary(len(files), all_detections)


def _do_redact(files: list[Path], detections: list[Detection]) -> None:
    from collections import defaultdict

    by_file: dict[str, list[Detection]] = defaultdict(list)
    for d in detections:
        by_file[d.file_path].append(d)

    redacted_count = 0
    for file_path in files:
        file_detections = by_file.get(str(file_path), [])
        if file_detections:
            redact_file(file_path, file_detections)
            redacted_count += 1

    err_console.print(f"[green]Redacted PANs in {redacted_count} file(s).[/green]")
