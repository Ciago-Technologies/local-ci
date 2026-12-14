package store

import "os"

func Save(path string, data []byte) {
	_ = os.WriteFile(path, data, 0o644)
	f, _ := os.Create(path + ".tmp")
	f.Close()
}
