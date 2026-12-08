# Лабораторная работа № 1 — «Энигма» на Go

- `code/` — программа, Makefile, примеры файлов и тесты.
- `doc/task.md` — условие задания.
- `report/report.pdf` — оформленный отчёт с титульным листом, содержанием, листингами и результатами проверок.
- `report/report.md` — редактируемый текст отчёта.

Для работы нужен Go 1.22 или новее. Внешних библиотек нет.

Из каталога `lab1/code`:

```sh
go test ./... -v
go run ./src -mode enc -key "SECRET" -pos "AAA" -in in/file.txt -out out/file_enc.bin
go run ./src -mode dec -key "SECRET" -pos "AAA" -in out/file_enc.bin -out out/file_dec.txt
```

Подробные команды и параметры приведены в `code/README.md`.
