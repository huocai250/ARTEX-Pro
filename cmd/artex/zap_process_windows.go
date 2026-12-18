//go:build windows

package main

import (
	"os/exec"
	"strconv"
)

func prepareZAPCommand(*exec.Cmd) {}

// zap.bat starts a child java.exe. taskkill /T closes that whole tree instead
// of leaving an orphaned ZAP daemon holding port 8282 after ARTEX exits.
func stopZAPCommand(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return exec.Command("taskkill", "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F").Run()
}
