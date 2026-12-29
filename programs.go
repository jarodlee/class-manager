package main

import "strings"

// A catalog entry is a local application file, never a shell command or an argument list.
func programPath(s string) bool {
	if len(s) < 9 || len(s) > 720 || !strings.HasPrefix(s[1:], ":\\") ||
		!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) ||
		strings.ContainsAny(s[3:], "/:\"<>|?*%") {
		return false
	}
	parts := strings.Split(strings.ToLower(s[3:]), "\\")
	if len(parts) < 2 {
		return false
	}
	for _, v := range parts {
		if v == "" || strings.TrimSpace(v) != v || strings.HasSuffix(v, ".") {
			return false
		}
		for _, r := range v {
			if r < 32 {
				return false
			}
		}
		switch v {
		case "windows", "users", "temp", "tmp", "downloads", "recycler", "$recycle.bin", "programdata", "classpower":
			return false
		}
	}
	name := parts[len(parts)-1]
	switch name {
	case "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "msiexec.exe", "reg.exe", "schtasks.exe", "shutdown.exe", "python.exe", "pythonw.exe", "node.exe", "bash.exe", "wsl.exe", "conhost.exe", "explorer.exe":
		return false
	}
	return len(name) > 4 && strings.HasSuffix(name, ".exe")
}
