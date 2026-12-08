package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type names []string

func (n *names) String() string { return strings.Join(*n, ", ") }
func (n *names) Set(value string) error {
	if value == "" {
		return fmt.Errorf("имя файла не должно быть пустым")
	}
	*n = append(*n, value)
	return nil
}

func run(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("enigma", flag.ContinueOnError)
	f.SetOutput(stderr)
	enc := f.Bool("e", false, "зашифровать архив")
	dec := f.Bool("d", false, "расшифровать контейнер")
	crack := f.Bool("attack", false, "восстановить одну неизвестную пару панели")
	key := f.String("key", "", "ключ проводки машины")
	rotors := f.String("rotors", "1,2,3,4", "четыре разных ротора 1..8, слева направо")
	pos := f.String("pos", "0,0,0,0", "четыре позиции 0..255, слева направо")
	reflector := f.Int("reflector", 1, "номер рефлектора 1..3")
	plug := f.String("plug", "", "пары байтов в hex: 41-42,50-4b")
	input := f.String("in", "", "входной файл")
	output := f.String("out", "", "выходной файл")
	format := f.String("format", "", "zip или tar; по умолчанию расширение входа")
	known := f.String("known", "", "файл с известным префиксом для атаки")
	var selected names
	f.Var(&selected, "select", "точное имя файла в архиве; флаг можно повторять")
	if err := f.Parse(args); err != nil {
		return err
	}
	modeCount := 0
	for _, enabled := range []bool{*enc, *dec, *crack} {
		if enabled {
			modeCount++
		}
	}
	if modeCount != 1 || f.NArg() != 0 {
		return fmt.Errorf("укажите один режим: -e, -d или -attack; справка: -h")
	}
	if *input == "" || (!*crack && *output == "") {
		return fmt.Errorf("укажите -in и -out")
	}
	c, err := parseConfig(*key, *rotors, *pos, *plug, *reflector)
	if err != nil {
		return err
	}
	if *crack {
		if *known == "" || len(selected) > 0 || *output != "" || *format != "" {
			return fmt.Errorf("для -attack нужен -known; -out, -format и -select не используются")
		}
		return attack(*input, *known, c, stdout)
	}
	if *known != "" || (*dec && (len(selected) > 0 || *format != "")) {
		return fmt.Errorf("-known применяется при атаке; -select и -format только при шифровании")
	}
	if *format == "" {
		*format = strings.TrimPrefix(strings.ToLower(filepath.Ext(*input)), ".")
	}
	if err := processFile(*input, *output, c, *dec, *format, selected); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Готово: %s\n", *output)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}
