// Command linelab is the test lab for AliasZero Line. It is not part of
// the relay. See test/linelab/README.md.
//
//	linelab wire NS_A NS_B CONTROL_FILE   user-space link with loss and delay
//	linelab dns ADDR ZONE_FILE            A and SRV answers for made-up domains
//	linelab smtp-sink ADDR CERT KEY DIR   SMTP server with STARTTLS
//	linelab keys DIR                      key pair for the benchmark
//	linelab bench-server --keys DIR       Line and TLS over TCP receivers
//	linelab bench-client --proto line|tcp delivery times to a CSV
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "see the comment at the top of main.go")
		os.Exit(2)
	}
	a := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "wire":
		err = wire(a[0], a[1], a[2])
	case "dns":
		err = dnsServe(a[0], a[1])
	case "smtp-sink":
		err = smtpSink(a[0], a[1], a[2], a[3])
	case "keys":
		err = keysCmd(a[0])
	case "bench-server":
		err = benchServer(a)
	case "bench-client":
		err = benchClient(a)
	default:
		err = fmt.Errorf("unknown command %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
