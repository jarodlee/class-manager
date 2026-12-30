package main

import (
	"path/filepath"
	"testing"
)

func TestProgramPath(t *testing.T) {
	for _, file := range []string{"D:\\教学软件\\打字通.exe", "C:\\Program Files (x86)\\Kingsoft\\TypeEasy\\TypeEasy.EXE"} {
		if !programPath(file) {
			t.Fatal(file)
		}
	}
	for _, file := range []string{"notepad.exe", "file://host/path.exe", "C:\\a.exe", "\\\\server\\share\\a.exe", "C:\\Program Files\\test.exe /x", "D:\\Tools\\..\\a.exe", "C:\\Windows\\System32\\cmd.exe", "D:\\Apps\\pwsh.exe", "C:\\App\\x.bat", "D:\\Apps\\a.exe:other.exe", "C:\\Users\\Public\\app.exe", "D:\\Stuff\\a.exe. ", "C:\\Apps\\x.exe\" \\a.exe"} {
		if programPath(file) {
			t.Fatal(file)
		}
	}
}

func TestTypingPaths(t *testing.T) {
	root := t.TempDir()
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		t.Setenv(env, "")
	}
	t.Setenv("ProgramFiles(x86)", filepath.Join(root, "Program Files (x86)"))
	fallback := filepath.Join(root, "Program Files (x86)", "Kingsoft", "TypeEasy", "TypeEasy.exe")
	for _, user := range []string{"Administrator.LAB-A", "学生 02"} {
		local := filepath.Join(root, "Users", user, "AppData", "Local")
		t.Setenv("LOCALAPPDATA", local)
		got := typingPaths()
		if len(got) != 6 || got[0] != filepath.Join(local, "Typeeasy", "TypeEasy.exe") || got[1] != fallback {
			t.Fatal(got)
		}
	}
	for _, local := range []string{"", "relative", `\\server\share`} {
		t.Setenv("LOCALAPPDATA", local)
		if got := typingPaths(); len(got) != 5 || got[0] != fallback {
			t.Fatal(got)
		}
	}
	for _, path := range []string{`C:\Users\Student\AppData\Local\Typeeasy\TypeEasy.exe`, `%LOCALAPPDATA%\Typeeasy\TypeEasy.exe`} {
		if programPath(path) {
			t.Fatal("custom path must remain blocked", path)
		}
	}
}
