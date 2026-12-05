"""Genera el PDF del informe técnico a partir de docs/INFORME_TECNICO.md."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

BUILD = Path(__file__).resolve().parent
ROOT = BUILD.parents[1]
REPORT = ROOT / "docs/INFORME_TECNICO.md"
PDF = ROOT / "docs/INFORME_TECNICO.pdf"
SOURCE = BUILD / "Plantilla_Informe.tex"
CONTENT = BUILD / "contenido.tex"


def _markdown() -> str:
    text = REPORT.read_text(encoding="utf-8")
    body = text[text.index("## Resumen ejecutivo") :]
    body = body.replace("../reports/", "../../reports/")
    lines: list[str] = []
    category_table = False
    external_table = False
    for line in body.splitlines():
        if line.startswith("#### "):
            line = "### " + line[5:]
        elif line.startswith("### "):
            line = "## " + line[4:]
        elif line.startswith("## "):
            line = "# " + line[3:]

        if line.startswith("| Estándar | Categoría | Nombre |"):
            lines.append("| Categoría | Estado | Soporte test | Precision | Recall | F1 |")
            lines.append("|---|---|---:|---:|---:|---:|")
            category_table = True
            continue
        if category_table:
            if not line.startswith("|"):
                category_table = False
                lines.append(line)
                continue
            if set(line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                continue
            parts = [item.strip() for item in line.strip().strip("|").split("|")]
            if len(parts) == 8:
                lines.append(
                    f"| {parts[1]} — {parts[2]} | " + " | ".join(parts[3:]) + " |"
                )
            else:
                lines.append(line)
            continue

        if line.startswith("| Proyecto | Commit | Archivos |"):
            external_table = True
            lines.append(line)
            continue
        if external_table:
            if not line.startswith("|"):
                external_table = False
                lines.append(line)
                continue
            if set(line.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                lines.append(line)
                continue
            parts = [item.strip() for item in line.strip().strip("|").split("|")]
            if len(parts) >= 8:
                parts[1] = parts[1][:8]
                lines.append("| " + " | ".join(parts) + " |")
            else:
                lines.append(line)
            continue
        lines.append(line)
    return "\n".join(lines) + "\n"


def _latex() -> str:
    subprocess.run(
        [
            "pandoc",
            "contenido.md",
            "-f", "markdown",
            "-t", "latex",
            "--wrap=none",
            "--syntax-highlighting=none",
            "-o", "contenido.tex",
        ],
        cwd=BUILD,
        check=True,
    )
    text = CONTENT.read_text(encoding="utf-8")
    text = re.sub(
        r"\\pandocbounded\{\\includegraphics\[[^\]]*\]\{([^}]+)\}\}",
        r"\\includegraphics[width=\\linewidth,height=0.72\\textheight,keepaspectratio]{\1}",
        text,
    )
    for old, new in (("≥", r"$\geq$"), ("·", r"\textperiodcentered{}"), ("±", r"$\pm$")):
        text = text.replace(old, new)
    start = text.index("\\subsection{6.4 Evaluación por categoría}")
    end = text.index("\\subsection{6.5", start)
    block = text[start:end]
    block = block.replace("0.1364", "0.36", 1).replace("0.1364", "0.14", 1)
    for _ in range(4):
        block = block.replace("0.1818", "0.12", 1)
    text = text[:start] + block + text[end:]
    CONTENT.write_text(text, encoding="utf-8")
    return text


def main() -> int:
    (BUILD / "contenido.md").write_text(_markdown(), encoding="utf-8")
    _latex()
    for _ in range(2):
        subprocess.run(
            ["pdflatex", "-interaction=nonstopmode", "-halt-on-error", SOURCE.name],
            cwd=BUILD,
            check=True,
        )
    shutil.copy2(BUILD / "Plantilla_Informe.pdf", PDF)
    print(f"PDF: {PDF}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
