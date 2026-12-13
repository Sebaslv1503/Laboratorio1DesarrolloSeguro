"""Interfaz de línea de comandos VULNMINER."""
from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

from . import __version__
from .scanner import scan, write_reports


def _model_candidates() -> list[Path]:
    candidates: list[Path] = []
    configured = os.environ.get("VULNMINER_MODEL")
    if configured:
        candidates.append(Path(configured).expanduser())
    package_data = Path(__file__).resolve().parent / "data" / "vulnminer.joblib"
    candidates.append(package_data)
    candidates.append(Path(__file__).resolve().parents[2] / "models" / "vulnminer.joblib")
    candidates.append(Path.cwd() / "models" / "vulnminer.joblib")
    return candidates


def default_model_path() -> Path:
    candidates = _model_candidates()
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[1]


def changed_files(base_ref: str, project_root: Path | None = None) -> list[str]:
    """Archivos modificados entre base_ref y HEAD, relativos a project_root."""
    root = (project_root or Path.cwd()).resolve()
    cwd = root.parent if root.is_file() else root
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "diff",
                "--relative",
                "--name-only",
                "--diff-filter=ACMRT",
                f"{base_ref}...HEAD",
            ],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(
            f"No se pudieron obtener los archivos modificados desde {base_ref}: {exc}"
        ) from exc
    return [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip()
    ]


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(
        prog="vulnminer",
        description="Clasificador experimental de riesgos de código para microservicios",
    )
    cli.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = cli.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("scan", help="analiza un proyecto o repositorio")
    cmd.add_argument("path", type=Path, help="directorio raíz del proyecto")
    cmd.add_argument(
        "--standards",
        default="owasp2025,api2023",
        help="lista separada por coma: owasp2025,api2023",
    )
    cmd.add_argument(
        "--format",
        default="json,html",
        help="formatos de salida: json,html,markdown",
    )
    cmd.add_argument(
        "--output",
        type=Path,
        default=Path("./reportes"),
        help="directorio de reportes",
    )
    cmd.add_argument(
        "--model",
        type=Path,
        default=None,
        help="ruta del modelo serializado; por defecto se busca en VULNMINER_MODEL, "
        "el paquete y models/vulnminer.joblib",
    )
    cmd.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="analiza solo estos archivos (rutas relativas a la raíz del proyecto)",
    )
    cmd.add_argument(
        "--changed-only",
        action="store_true",
        help="analiza solo los archivos modificados respecto de --base-ref",
    )
    cmd.add_argument(
        "--base-ref",
        default="origin/main",
        help="referencia base para --changed-only (por defecto origin/main)",
    )
    cmd.add_argument("--author", default="", help="autor del PR para el resumen markdown")
    cmd.add_argument("--pr-number", default="", help="número del PR para el resumen markdown")
    cmd.add_argument("--pr-title", default="", help="título del PR para el resumen markdown")
    cmd.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="termina con código 2 si se reportan hallazgos",
    )
    return cli


def _format_categories(finding: dict, key: str) -> str:
    return ", ".join(item["code"] for item in finding[key]) or "—"


def _print_findings(report: dict) -> None:
    for index, finding in enumerate(report["findings"], 1):
        location = (
            f"{finding['file']}:{finding['line']}"
            if finding.get("line")
            else finding["file"]
        )
        print("-" * 48)
        print(f"HALLAZGO {index:03d}")
        print("-" * 48)
        print(f"Servicio: {finding['microservice']}")
        print(f"Archivo: {location}")
        print(f"OWASP Top 10: {_format_categories(finding, 'owasp_top10_2025')}")
        print(f"OWASP API: {_format_categories(finding, 'owasp_api_2023')}")
        print(f"CWE: {finding.get('cwe') or '—'}")
        print(f"Problema potencial: {finding['problem']}")
        print(f"Evidencia: {finding['evidence']['description']}")
        if finding["evidence"].get("line_excerpt"):
            print(f"  {finding['evidence']['line_excerpt']}")
        print(f"Confianza del modelo: {finding['confidence']:.2f}")
        print(f"Severidad estimada: {finding['severity_estimate']}")
        print(f"  Justificación: {finding['severity_basis']}")
        print(f"Estado: {finding['status']}")
        for recommendation in finding["recommendations"]:
            print(f"Recomendación: {recommendation}")
    print("=" * 48)


def main() -> int:
    args = parser().parse_args()
    standards = {value.strip().lower() for value in args.standards.split(",") if value.strip()}
    formats = {value.strip().lower() for value in args.format.split(",") if value.strip()}
    if "md" in formats:
        formats.discard("md")
        formats.add("markdown")
    unknown = standards - {"owasp2025", "api2023"}
    bad_formats = formats - {"json", "html", "markdown"}
    if unknown or not standards:
        raise SystemExit(f"Estándares no válidos: {', '.join(sorted(unknown)) or '(vacío)'}")
    if bad_formats or not formats:
        raise SystemExit(f"Formatos no válidos: {', '.join(sorted(bad_formats)) or '(vacío)'}")

    only_files: list[str] | None = None
    if args.files is not None or args.changed_only:
        selected = list(args.files or [])
        if args.changed_only:
            selected.extend(changed_files(args.base_ref, args.path))
        only_files = list(dict.fromkeys(selected))

    pr_metadata = {
        "author": args.author,
        "number": args.pr_number,
        "title": args.pr_title,
    }
    model_path = args.model or default_model_path()
    report = scan(
        args.path,
        model_path,
        standards,
        args.output,
        only_files=only_files,
        pr_metadata=pr_metadata,
    )
    paths = write_reports(report, args.output, formats)

    summary = report["summary"]
    demonstrated = summary["categories_demonstrated"]
    print("=" * 48)
    print("VULNMINER - SECURITY SCAN")
    print("=" * 48)
    print(f"Proyecto: {report.get('project_name') or report['project_root']}")
    print(f"Microservicios identificados: {summary['microservices']}")
    print(f"Archivos analizados: {summary['files_analyzed']}")
    print(f"Hallazgos potenciales: {summary['potential_findings']}")
    print(
        "Categorías demostradas: "
        f"OWASP 2025 {len(demonstrated['owasp_top10_2025'])}/10 | "
        f"API 2023 {len(demonstrated['owasp_api_2023'])}/10"
    )
    for service in report.get("services", []):
        technologies = ", ".join(service["technologies"]) or "tecnologías no detectadas"
        print(f"  - {service['name']} ({service['files']} archivos; {technologies})")
    _print_findings(report)
    print("REPORTES GENERADOS")
    print("-" * 48)
    for path in paths:
        print(f"  {path}")
    print("=" * 48)
    if args.fail_on_findings and summary["potential_findings"]:
        return 2
    return 0
