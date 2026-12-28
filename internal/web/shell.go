package web

import "sync"

// ShellSource supplies what the page shell shows besides the current user.
type ShellSource struct {
	Version string
	Sites   func() ([]string, error)
}

var (
	shellMu sync.RWMutex
	shell   ShellSource
)

// SetShell installs the shell data used by NewChrome.
func SetShell(s ShellSource) {
	shellMu.Lock()
	defer shellMu.Unlock()
	shell = s
}

func currentShell() ShellSource {
	shellMu.RLock()
	defer shellMu.RUnlock()
	return shell
}
