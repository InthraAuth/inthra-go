package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/InthraAuth/inthra-go"
)

// The reset link points at your own frontend. Pass the token from that link
// to ResetPassword; no session is created by the reset.
func main() {
	client, err := inthra.New(
		os.Getenv("INTHRA_PROJECT_CREDENTIAL"),
		inthra.WithProjectID(os.Getenv("INTHRA_PROJECT_ID")),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	if token := os.Getenv("RESET_TOKEN"); token != "" {
		res, err := client.Recovery.ResetPassword(ctx, "", inthra.PasswordResetRequest{
			Token:       token,
			NewPassword: os.Getenv("NEW_PASSWORD"),
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(res.Message)
		return
	}

	res, err := client.Recovery.RequestReset(ctx, "", inthra.ForgotPasswordRequest{
		Email: os.Getenv("CUSTOMER_EMAIL"),
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.Message)
}
