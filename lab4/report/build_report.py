from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent
try:
    result = subprocess.run(
        ["latexmk", "-xelatex", "-interaction=nonstopmode",
         "-halt-on-error", "-file-line-error", "report.tex"],
        cwd=root,
    )
except FileNotFoundError:
    print("Для сборки установите XeLaTeX и latexmk.", file=sys.stderr)
    sys.exit(1)
sys.exit(result.returncode)
