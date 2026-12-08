import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


root = Path(__file__).resolve().parent
data = json.loads((root / "data/results.json").read_text(encoding="utf-8"))
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
fig, ax = plt.subplots(figsize=(8.5, 4))
ax.hist(data["avalanche"], bins=range(100, 156, 2), color="#42658a", edgecolor="white")
ax.axvline(128, color="#9b3535", linestyle="--", label="Теоретическое среднее: 128")
ax.set(xlabel="Число изменившихся бит SHA-256", ylabel="Число испытаний")
ax.legend()
fig.tight_layout()
fig.savefig(root / "images/avalanche.pdf")
plt.close(fig)
rows = [f"{x['run']} & {x['attempts']} & {x['seconds']:.4f} & \\texttt{{{x['hash']}}} \\\\\\hline" for x in data["collisions"]]
table = r"\begin{tabular}{|c|r|r|l|}\hline Запуск & Попытки & Время, с & Общий хеш \\\hline" + "\n" + "\n".join(rows) + "\n" + r"\end{tabular}"
(root / "data/collision_rows.tex").write_text(table, encoding="utf-8")
password_rows = [str(i + 1) + r" & \texttt{" + row["salt"] + r"} & \texttt{" + row["hash"][:16] + r"} \\\hline" for i, row in enumerate(data["password_records"])]
password_table = r"\begin{tabular}{|c|l|l|}\hline Запись & Соль (hex) & Начало хеша (hex) \\\hline" + "\n" + "\n".join(password_rows) + "\n" + r"\end{tabular}"
(root / "data/password_rows.tex").write_text(password_table, encoding="utf-8")
values = {
    "AvalancheMean": f"{data['avalanche_mean']:.4f}",
    "UniqueMean": f"{data['unique_avalanche_mean']:.4f}",
    "MeanAttempts": f"{data['mean_attempts']:.1f}",
    "PasswordTime": f"{data['password_mean_seconds']:.4f}",
    "DictionaryDays": f"{data['dictionary_days']:.2f}",
    "MessageHash": data["sha256"], "MacTag": data["hmac"],
}
(root / "data/results.tex").write_text("\n".join("\\newcommand{\\" + k + "}{" + v + "}" for k, v in values.items()), encoding="utf-8")
