// gx_hello: the smallest Go program that does something visible. It reaches main (the runtime has
// started: heap, scheduler, sysmon, signal and console set-up), writes a file and prints a line.
package main

import (
	"fmt"
	"os"
)

func main() {
	msg := fmt.Sprintf("gx-hello: ok args=%d", len(os.Args))
	if err := os.WriteFile(`C:\result_gohello.txt`, []byte(msg), 0o644); err != nil {
		fmt.Println("gx-hello: write failed:", err)
		os.Exit(2)
	}
	fmt.Println(msg)
}
