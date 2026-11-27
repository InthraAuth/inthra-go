package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/InthraAuth/inthra-go"
)

func main() {
	client, err := inthra.New(
		os.Getenv("INTHRA_PROJECT_CREDENTIAL"),
		inthra.WithBaseURL("https://inthra.dev/api"),
		inthra.WithProjectID(os.Getenv("INTHRA_PROJECT_ID")),
	)
	if err != nil {
		log.Fatal(err)
	}

	email := os.Getenv("CUSTOMER_EMAIL")
	code := os.Getenv("CUSTOMER_CODE")

	if code == "" {
		msg, err := client.Passwordless.RequestPasswordlessCode(context.Background(), email)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(msg.Message)
		return
	}

	session, err := client.Passwordless.VerifyPasswordlessCode(context.Background(), email, code)
	if err != nil {
		log.Fatal(err)
	}
	if session.MFARequired {
		fmt.Printf("MFA challenge: %s\n", session.ChallengeToken)
		return
	}
	fmt.Printf("access token: %s\n", session.AccessToken)
}
