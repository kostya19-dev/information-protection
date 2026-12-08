import json
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent / "data"
    demo = json.loads((root / "demo.json").read_text(encoding="utf-8"))
    measurements = json.loads((root / "measurements.json").read_text(encoding="utf-8"))
    lines = [r"\begin{table}[H]", r"\caption{Размеры файлов до и после шифрования}\label{tab:files}",
             r"\centering", r"\begin{tabularx}{\textwidth}{|Y|r|r|}\hline",
             r"Файл & Исходный, байт & Контейнер, байт \\\hline"]
    for record in demo["files"]:
        lines.append(f"{record['name']} & {record['bytes']} & {record['encrypted_bytes']} " + r"\\\hline")
    lines += [r"\end{tabularx}", r"\end{table}", r"\begin{table}[H]",
              r"\caption{Совпадающие SHA-256 исходных и восстановленных файлов}\label{tab:hashes}",
              r"\centering", r"\begin{tabularx}{\textwidth}{|l|Y|}\hline",
              r"Файл & SHA-256 (две строки по 32 символа) \\\hline"]
    for record in demo["files"]:
        digest = record["sha256_original"]
        assert digest == record["sha256_restored"]
        lines.append(record["name"] + r" & \texttt{" + digest[:32] + r"}\newline\texttt{" + digest[32:] + r"} \\\hline")
    lines += [r"\end{tabularx}", r"\end{table}"]
    (root / "file_results.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
    lines = [r"\begin{table}[H]", r"\caption{Время работы и пиковое потребление памяти}\label{tab:measure}",
             r"\centering", r"\begin{tabular}{|r|r|r|r|}\hline",
             r"Размер, МиБ & Шифрование, с & Расшифровка, с & RSS, МиБ \\\hline"]
    for row in measurements:
        cells = [str(row["mib"]), f"{row['encrypt_median']:.3f}",
                 f"{row['decrypt_median']:.3f}", f"{row['max_rss_kib'] / 1024:.2f}"]
        lines.append(" & ".join(cell.replace(".", ",") for cell in cells) + r" \\\hline")
    lines += [r"\end{tabular}", r"\end{table}"]
    (root / "measurement_results.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
