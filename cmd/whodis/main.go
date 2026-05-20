package main

import (
	"fmt"
	"os"

	"whodis/internal/whodis"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] == "-h" || os.Args[1] == "--help" {
		fmt.Fprintln(os.Stderr, "usage: whodis <domain-or-url>")
		fmt.Fprintln(os.Stderr, "writes a Markdown report on the domain to the current directory")
		os.Exit(2)
	}

	path, err := whodis.Run(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Println("report written to", path)
}
