package main

import (
	"archive/tar"
	"archive/zip"
	"fmt"
	"io"
	"time"
)

func validateArchive(src io.ReaderAt, size int64, format string) error {
	if format == "zip" {
		_, err := zip.NewReader(src, size)
		return err
	}
	_, err := tar.NewReader(io.NewSectionReader(src, 0, size)).Next()
	if err == io.EOF {
		return nil
	}
	return err
}

func transformArchive(dst io.Writer, src io.ReaderAt, size int64, c config, h header) error {
	selected := map[string]bool{}
	for _, name := range h.Selected {
		selected[name] = false
	}
	var err error
	if h.Format == "zip" {
		err = transformZIP(dst, src, size, c, h, selected)
	} else {
		err = transformTAR(dst, src, size, c, h, selected)
	}
	if err != nil {
		return err
	}
	for name, found := range selected {
		if !found {
			return fmt.Errorf("файл %q не найден в архиве", name)
		}
	}
	return nil
}

func transformZIP(dst io.Writer, src io.ReaderAt, size int64, c config, h header, selected map[string]bool) error {
	reader, err := zip.NewReader(src, size)
	if err != nil {
		return err
	}
	writer := zip.NewWriter(dst)
	defer writer.Close()
	if err := writer.SetComment(reader.Comment); err != nil {
		return err
	}
	for i, file := range reader.File {
		found, chosen := selected[file.Name]
		if !chosen {
			if err := writer.Copy(file); err != nil {
				return err
			}
			continue
		}
		if found {
			return fmt.Errorf("неоднозначное имя %q", file.Name)
		}
		if !file.Mode().IsRegular() {
			return fmt.Errorf("%q не является обычным файлом", file.Name)
		}
		selected[file.Name] = true
		in, err := file.Open()
		if err != nil {
			return err
		}
		meta := file.FileHeader
		meta.Extra = append([]byte(nil), file.Extra...)
		meta.Modified = time.Time{}
		out, err := writer.CreateHeader(&meta)
		if err != nil {
			in.Close()
			return err
		}
		_, err = copyStream(out, in, newMachine(c, h.Salt, i+1))
		closeErr := in.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return writer.Close()
}

func transformTAR(dst io.Writer, src io.ReaderAt, size int64, c config, h header, selected map[string]bool) error {
	reader := tar.NewReader(io.NewSectionReader(src, 0, size))
	writer := tar.NewWriter(dst)
	defer writer.Close()
	for i := 0; ; i++ {
		meta, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		found, chosen := selected[meta.Name]
		var m *machine
		if chosen {
			if found {
				return fmt.Errorf("неоднозначное имя %q", meta.Name)
			}
			if meta.Typeflag != tar.TypeReg && meta.Typeflag != tar.TypeRegA {
				return fmt.Errorf("%q не является обычным файлом", meta.Name)
			}
			selected[meta.Name] = true
			m = newMachine(c, h.Salt, i+1)
		}
		if err := writer.WriteHeader(meta); err != nil {
			return err
		}
		if _, err := copyStream(writer, reader, m); err != nil {
			return err
		}
	}
	return writer.Close()
}
