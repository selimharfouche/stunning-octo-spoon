import csv
import io
import json
from collections import Counter

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .detector import Detection

console = Console()

_NETWORK_COLORS: dict[str, str] = {
    "Visa": "blue",
    "Mastercard": "red",
    "Amex": "green",
    "Discover": "dark_orange",
    "JCB": "magenta",
}


def print_detections_table(detections: list[Detection]) -> None:
    if not detections:
        console.print("[yellow]No PANs detected.[/yellow]")
        return

    table = Table(
        box=box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
        highlight=True,
    )
    table.add_column("File", style="dim", overflow="fold")
    table.add_column("Line", justify="right", style="cyan", no_wrap=True)
    table.add_column("Masked PAN", style="bold", no_wrap=True)
    table.add_column("Network", no_wrap=True)
    table.add_column("Luhn", justify="center", no_wrap=True)

    for d in detections:
        color = _NETWORK_COLORS.get(d.network, "white")
        network_text = Text(d.network, style=color)
        luhn_cell = Text("✓", style="green") if d.luhn_valid else Text("✗", style="red")
        table.add_row(
            d.file_path,
            str(d.line_number),
            d.masked_pan,
            network_text,
            luhn_cell,
        )

    console.print(table)


def print_summary(total_files: int, detections: list[Detection]) -> None:
    by_network = Counter(d.network for d in detections)
    luhn_valid = sum(1 for d in detections if d.luhn_valid)

    lines = [
        f"[bold]Files scanned:[/bold]  {total_files}",
        f"[bold]PANs found:[/bold]     {len(detections)} "
        f"([green]{luhn_valid} Luhn-valid[/green], "
        f"[red]{len(detections) - luhn_valid} invalid[/red])",
    ]
    if by_network:
        breakdown = "  ".join(
            f"[{_NETWORK_COLORS.get(n, 'white')}]{n}[/]: {c}"
            for n, c in sorted(by_network.items())
        )
        lines.append(f"[bold]By network:[/bold]     {breakdown}")

    console.print(Panel("\n".join(lines), title="[bold]Scan Summary[/bold]", expand=False))


def _detections_to_dicts(detections: list[Detection]) -> list[dict]:
    return [
        {
            "file_path": d.file_path,
            "line_number": d.line_number,
            "masked_pan": d.masked_pan,
            "network": d.network,
            "luhn_valid": d.luhn_valid,
        }
        for d in detections
    ]


def export_json(detections: list[Detection], total_files: int) -> str:
    by_network = Counter(d.network for d in detections)
    payload = {
        "scan_summary": {
            "total_files_scanned": total_files,
            "total_pans_found": len(detections),
            "luhn_valid": sum(1 for d in detections if d.luhn_valid),
            "by_network": dict(sorted(by_network.items())),
        },
        "detections": _detections_to_dicts(detections),
    }
    return json.dumps(payload, indent=2)


def export_csv(detections: list[Detection]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf,
        fieldnames=["file_path", "line_number", "masked_pan", "network", "luhn_valid"],
    )
    writer.writeheader()
    writer.writerows(_detections_to_dicts(detections))
    return buf.getvalue()
