package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Cordn-msg/cordn-go/storage"
)

type manifest struct {
	KeyPackages []struct {
		Ref string `json:"key_package_ref"`
	} `json:"key_packages"`
	Welcomes []struct {
		Target string `json:"target_stable_pubkey"`
	} `json:"welcomes"`
	JoinRequests []struct {
		GroupID string `json:"group_id"`
	} `json:"join_requests"`
	Routing []struct {
		GroupID string `json:"group_id"`
	} `json:"group_routing"`
}

func main() {
	if len(os.Args) != 4 {
		fatal("usage: <ts-db> <manifest.json> <new-go-db>")
	}
	sourcePath, manifestPath, outputPath := os.Args[1], os.Args[2], os.Args[3]
	if _, err := os.Stat(outputPath); !errors.Is(err, os.ErrNotExist) {
		fatal("output must not already exist")
	}

	sourceBytes, err := os.ReadFile(sourcePath)
	if err != nil {
		fatal(err.Error())
	}
	copyPath := outputPath + ".ts-copy"
	if _, err := os.Stat(copyPath); !errors.Is(err, os.ErrNotExist) {
		fatal("TypeScript source copy must not already exist")
	}
	if err := os.WriteFile(copyPath, sourceBytes, 0600); err != nil {
		fatal(err.Error())
	}
	source, err := storage.Open(copyPath, storage.Full)
	if err != nil {
		fatal(err.Error())
	}
	defer source.Close()

	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		fatal(err.Error())
	}
	var expected manifest
	if err := json.Unmarshal(manifestBytes, &expected); err != nil {
		fatal(err.Error())
	}
	target, err := storage.Open(outputPath, storage.Full)
	if err != nil {
		fatal(err.Error())
	}
	for _, expectedPackage := range expected.KeyPackages {
		record, err := source.GetKeyPackage(expectedPackage.Ref)
		if err != nil || record == nil {
			fatal(fmt.Sprintf("read source key package %s: %v", expectedPackage.Ref, err))
		}
		if _, err := target.PublishKeyPackage(*record); err != nil {
			fatal(err.Error())
		}
	}
	for _, identity := range unique(welcomeTargets(expected)) {
		records, err := source.FetchWelcomes(identity, nil)
		if err != nil {
			fatal(err.Error())
		}
		for _, record := range records {
			if _, err := target.StoreWelcome(record); err != nil {
				fatal(err.Error())
			}
		}
	}
	for _, group := range unique(groups(expected)) {
		requests, err := source.FetchJoinRequests(group, nil)
		if err != nil {
			fatal(err.Error())
		}
		for _, record := range requests {
			if _, err := target.StoreJoinRequest(record); err != nil {
				fatal(err.Error())
			}
		}
		messages, err := source.FetchGroupMessages(group, 0)
		if err != nil {
			fatal(err.Error())
		}
		for _, record := range messages {
			if _, err := target.AppendGroupMessage(record.GroupID, record.Bytes, record.CreatedAt); err != nil {
				fatal(err.Error())
			}
		}
	}
	if err := target.Close(); err != nil {
		fatal(err.Error())
	}
	fmt.Println(outputPath)
}

func welcomeTargets(expected manifest) []string {
	values := make([]string, 0, len(expected.Welcomes))
	for _, record := range expected.Welcomes {
		values = append(values, record.Target)
	}
	return values
}

func groups(expected manifest) []string {
	values := make([]string, 0, len(expected.JoinRequests)+len(expected.Routing))
	for _, record := range expected.JoinRequests {
		values = append(values, record.GroupID)
	}
	for _, record := range expected.Routing {
		values = append(values, record.GroupID)
	}
	return values
}

func unique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func fatal(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
