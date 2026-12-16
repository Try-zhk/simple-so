package main

import (
	"os"
	"testing"
)

// tempDirRetry 与 t.TempDir 等价，但清理时容忍偶发的
// "unlinkat ... bad file descriptor"：全量套件里偶发有 fd 被
// 并发回收，RemoveAll 报错会把无关用例判失败（CI 实证三次，
// 每次落在不同用例）。目录已消失即算清理完成。
func tempDirRetry(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "driftline-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := 0; i < 5; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				return
			}
		}
	})
	return dir
}
