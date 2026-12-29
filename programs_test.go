package main

import "testing"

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
