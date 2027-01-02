#!/usr/bin/env python3
import argparse
from pathlib import Path
from fpdf import FPDF


class VyakGuidePDF(FPDF):
    def __init__(self, banner: str):
        super().__init__()
        self.banner = banner

    def header(self):
        self.set_font("DejaVu", "B", 8)
        self.set_text_color(80, 80, 80)
        self.cell(0, 6, f"Vyak v0.1 Master Guide | {self.banner}", align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(200, 200, 200)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)

    def footer(self):
        self.set_y(-12)
        self.set_font("DejaVu", "I", 8)
        self.set_text_color(110, 110, 110)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")


def render_markdown(pdf: VyakGuidePDF, title: str, text: str) -> None:
    pdf.add_page()
    pdf.set_font("DejaVu", "B", 15)
    pdf.set_text_color(20, 40, 80)
    pdf.multi_cell(pdf.epw, 8, title)
    pdf.ln(2)

    in_code = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r\n")
        if line.strip().startswith("```"):
            in_code = not in_code
            pdf.ln(1)
            continue
        if in_code:
            pdf.set_font("DejaVuMono", "", 8)
            pdf.set_text_color(30, 30, 30)
            safe = line if line else " "
            pdf.multi_cell(pdf.epw, 4.2, safe)
            continue
        if line.startswith("# "):
            pdf.set_font("DejaVu", "B", 13)
            pdf.set_text_color(20, 40, 80)
            pdf.ln(2)
            pdf.multi_cell(pdf.epw, 6.5, line[2:].strip())
        elif line.startswith("## "):
            pdf.set_font("DejaVu", "B", 11)
            pdf.set_text_color(30, 60, 100)
            pdf.ln(1.5)
            pdf.multi_cell(pdf.epw, 5.5, line[3:].strip())
        elif line.startswith("### "):
            pdf.set_font("DejaVu", "B", 10)
            pdf.set_text_color(50, 50, 50)
            pdf.ln(1)
            pdf.multi_cell(pdf.epw, 5, line[4:].strip())
        elif not line.strip():
            pdf.ln(2)
        else:
            pdf.set_font("DejaVu", "", 9.5)
            pdf.set_text_color(20, 20, 20)
            pdf.multi_cell(pdf.epw, 4.8, line)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate docs/VYAK_MASTER_GUIDE.pdf")
    parser.add_argument("--phase", required=True)
    parser.add_argument("--status", required=True, choices=["builder", "verified"])
    parser.add_argument("--out", default="docs/VYAK_MASTER_GUIDE.pdf")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    fonts_dir = repo_root / "scripts" / "fonts"

    if args.status == "builder":
        banner = f"Gate Phase {args.phase}: BUILDER-COMPLETE (verifier pending)"
    else:
        banner = f"Gate Phase {args.phase}: VERIFIED"

    pdf = VyakGuidePDF(banner=banner)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_font("DejaVu", "", str(fonts_dir / "DejaVuSans.ttf"))
    pdf.add_font("DejaVu", "B", str(fonts_dir / "DejaVuSans-Bold.ttf"))
    pdf.add_font("DejaVu", "I", str(fonts_dir / "DejaVuSans-Oblique.ttf"))
    pdf.add_font("DejaVuMono", "", str(fonts_dir / "DejaVuSansMono.ttf"))

    # Cover page
    pdf.add_page()
    pdf.ln(30)
    pdf.set_font("DejaVu", "B", 24)
    pdf.set_text_color(15, 35, 75)
    pdf.multi_cell(pdf.epw, 12, "Vyak (.vk) Master Reference Guide", align="C")
    pdf.ln(6)
    pdf.set_font("DejaVu", "I", 12)
    pdf.set_text_color(60, 60, 60)
    pdf.multi_cell(pdf.epw, 7, "Standalone Statically Typed Zero-GC Language & Toolchain (v0.1)", align="C")
    pdf.ln(14)
    pdf.set_font("DejaVu", "B", 13)
    if args.status == "verified":
        pdf.set_text_color(20, 110, 40)
    else:
        pdf.set_text_color(170, 95, 0)
    pdf.multi_cell(pdf.epw, 8, banner, align="C")

    sections = [
        ("PROGRESS.md", repo_root / "PROGRESS.md"),
        ("SPEC.md", repo_root / "SPEC.md"),
        ("01_LANGUAGE_SPEC.md", repo_root / "docs" / "01_LANGUAGE_SPEC.md"),
        ("02_KARAKA_BORROW_MODEL.md", repo_root / "docs" / "02_KARAKA_BORROW_MODEL.md"),
        ("03_COMPILER_AND_BACKENDS.md", repo_root / "docs" / "03_COMPILER_AND_BACKENDS.md"),
        ("04_RUNTIME_AND_CLI.md", repo_root / "docs" / "04_RUNTIME_AND_CLI.md"),
        ("05_VERIFICATION_RUNBOOK.md", repo_root / "docs" / "05_VERIFICATION_RUNBOOK.md"),
        ("ADR.md", repo_root / "ADR.md"),
        ("ROADMAP_V02.md", repo_root / "ROADMAP_V02.md"),
    ]
    for title, path in sections:
        if path.exists():
            render_markdown(pdf, title, path.read_text(encoding="utf-8"))

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = repo_root / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(out_path))
    print(f"Generated {out_path} ({banner})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
