package accountcli_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accountcli"
)

// An application mounts the commands as "app user ...", opened with the
// same account configuration as its server.
func ExampleRun() {
	var accounts *account.Service // from account.New
	if len(os.Args) < 2 || os.Args[1] != "user" {
		return
	}
	err := accountcli.Run(context.Background(), accounts, os.Args[2:], os.Stdin, os.Stdout)
	if errors.Is(err, accountcli.ErrUsage) {
		fmt.Fprintf(os.Stderr, "%s\n\n%s", err, accountcli.Usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}
