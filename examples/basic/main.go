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

	methods, err := client.Auth.AuthMethods(context.Background(), os.Getenv("INTHRA_PROJECT_ID"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("enabled methods: %v\n", methods.Methods)
}
