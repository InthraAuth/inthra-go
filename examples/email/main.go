package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/InthraAuth/inthra-go"
)

// Requires an API key created with the email.send scope. Provider settings
// and sender address come from the project's email configuration.
func main() {
	client, err := inthra.New(
		os.Getenv("INTHRA_PROJECT_CREDENTIAL"),
		inthra.WithProjectID(os.Getenv("INTHRA_PROJECT_ID")),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	to := []string{os.Getenv("CUSTOMER_EMAIL")}

	if templateID := os.Getenv("RESEND_TEMPLATE_ID"); templateID != "" {
		res, err := client.Email.SendTemplate(ctx, "", to, templateID, map[string]any{
			"name": os.Getenv("CUSTOMER_NAME"),
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("provider message:", res.MessageID)
		return
	}

	res, err := client.Email.SendRaw(ctx, "", to, "Hello from Inthra",
		"<p>Hello from Inthra.</p>", "Hello from Inthra.")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("provider message:", res.MessageID)
}
