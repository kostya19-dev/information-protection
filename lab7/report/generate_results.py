import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

root = Path(__file__).resolve().parent
data = json.loads((root / "data/results.json").read_text(encoding="utf-8"))
values = {}
for name, row in zip(("Short", "Long"), data["experiments"]):
    values[name + "Encrypt"] = f"{row['encrypt_seconds']:.3f}"
    values[name + "Attack"] = f"{row['attack_seconds']:.3f}"
(root / "data/timings.tex").write_text("\n".join("\\newcommand{\\" + key + "}{" + value + "}" for key, value in values.items()), encoding="utf-8")
alphabet = data["teacher"]["alphabet"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
series = [("Исходный текст", data["plain"])] + [
    (f"Ключ {row['key_length']} букв", row["statistics"]) for row in data["experiments"]]
fig, axes = plt.subplots(3, 1, figsize=(9, 7), sharex=True)
for ax, (label, stats) in zip(axes, series):
    ax.bar(list(alphabet), [100 * x for x in stats["frequencies"]], color="#42658a")
    ax.set(ylabel="Частота, %", title=label)
    ax.set_ylim(0, 12)
fig.tight_layout()

"Берётся ключевое слово, например КЛЮЧ."
fig.savefig(root / "images/frequencies.pdf")
plt.close(fig)
fig, ax = plt.subplots(figsize=(9, 4))
for label, stats in series:
    ax.plot(list(alphabet), [100 * x for x in stats["frequencies"]], marker=".", label=label)
ax.set(xlabel="Буква", ylabel="Частота, %")
ax.legend()
fig.tight_layout()
fig.savefig(root / "images/comparison.pdf")
plt.close(fig)
fig, ax = plt.subplots(figsize=(9, 3.8))
rows = data["teacher"]["candidates"]
ax.plot([x["length"] for x in rows], [x["ic"] for x in rows], marker=".")
ax.axhline(1 / 32, linestyle="--", color="gray", label="Равномерное распределение: 1/32")
ax.axvline(7, linestyle=":", color="#9b3535", label="Выбранный период: 7")
ax.set(xlabel="Предполагаемая длина ключа", ylabel="Средний индекс совпадений")
ax.legend()
fig.tight_layout()
fig.savefig(root / "images/ic.pdf")
plt.close(fig)
rows = []
for length in (1, 2, 3, 4, 5, 7, 14, 21, 28, 35):
    row = data["teacher"]["candidates"][length - 1]
    rows.append(f"{length} & {row['votes']} & {row['ic']:.5f} & {row['chi2']:.2f} \\\\\\hline")
table = r"\begin{tabular}{|c|r|c|r|}\hline Длина & Голоса Казиски & Средний IC & Сумма $\chi^2$ \\\hline" + "\n" + "\n".join(rows) + "\n" + r"\end{tabular}"
(root / "data/hypotheses.tex").write_text(table, encoding="utf-8")
rows = []
for label, stats in series:
    rows.append(f"{label} & {stats['ic']:.5f} & {stats['entropy']:.4f} \\\\\\hline")
table = r"\begin{tabular}{|l|c|c|}\hline Последовательность & IC & Энтропия, бит/букву \\\hline" + "\n" + "\n".join(rows) + "\n" + r"\end{tabular}"
(root / "data/statistics.tex").write_text(table, encoding="utf-8")
plain = (root / "data/teacher_plain.txt").read_text(encoding="utf-8")
(root / "data/teacher_excerpt.txt").write_text("\n".join(plain[i:i + 64] for i in range(0, 384, 64)), encoding="utf-8")
