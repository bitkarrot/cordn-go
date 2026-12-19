package server

import (
	"encoding/json"
	"errors"

	"github.com/nbd-wtf/go-nostr"
)

const (
	KindDeletion           = 5
	KindRelayList          = 10002
	KindServerAnnouncement = 11316
	KindToolsList          = 11317
	KindAppHandler         = 31990
)

type AnnouncementOptions struct {
	ServerInfo   ServerInfo
	Capabilities ContextVMCapabilities
	RelayURLs    []string
}

// BuildServerAnnouncement creates and signs a kind 11316 ContextVM server announcement event.
func BuildServerAnnouncement(options AnnouncementOptions, privateKey string) (nostr.Event, error) {
	if privateKey == "" {
		return nostr.Event{}, errors.New("missing server private key for announcement")
	}
	contentMap := map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo": map[string]string{
			"name":    options.ServerInfo.Name,
			"title":   options.ServerInfo.Title,
			"version": options.ServerInfo.Version,
		},
		"instructions": options.ServerInfo.Instructions,
	}
	if options.ServerInfo.Website != "" {
		contentMap["serverInfo"].(map[string]string)["websiteUrl"] = options.ServerInfo.Website
	}
	rawContent, err := json.Marshal(contentMap)
	if err != nil {
		return nostr.Event{}, err
	}

	tags := nostr.Tags{
		{"name", options.ServerInfo.Name},
	}
	if options.ServerInfo.Instructions != "" {
		tags = append(tags, nostr.Tag{"about", options.ServerInfo.Instructions})
	}
	if options.ServerInfo.Website != "" {
		tags = append(tags, nostr.Tag{"website", options.ServerInfo.Website})
	}
	tags = append(tags, nostr.Tag{"support_encryption"}, nostr.Tag{"support_encryption_ephemeral"})
	if options.Capabilities.OversizedTransfer {
		tags = append(tags, nostr.Tag{"support_oversized_transfer"})
	}
	if options.Capabilities.OpenStream {
		tags = append(tags, nostr.Tag{"support_open_stream"})
	}

	event := nostr.Event{
		Kind:      KindServerAnnouncement,
		CreatedAt: nostr.Now(),
		Content:   string(rawContent),
		Tags:      tags,
	}
	if err := event.Sign(privateKey); err != nil {
		return nostr.Event{}, err
	}
	return event, nil
}

// BuildToolsList creates and signs a kind 11317 ContextVM tools list event.
func BuildToolsList(tools []ToolDefinition, privateKey string) (nostr.Event, error) {
	if privateKey == "" {
		return nostr.Event{}, errors.New("missing server private key for tools list")
	}
	contentMap := map[string]any{
		"tools": tools,
	}
	rawContent, err := json.Marshal(contentMap)
	if err != nil {
		return nostr.Event{}, err
	}

	event := nostr.Event{
		Kind:      KindToolsList,
		CreatedAt: nostr.Now(),
		Content:   string(rawContent),
		Tags:      nostr.Tags{},
	}
	if err := event.Sign(privateKey); err != nil {
		return nostr.Event{}, err
	}
	return event, nil
}

// BuildRelayList creates and signs a kind 10002 NIP-65 relay list metadata event.
func BuildRelayList(relayURLs []string, privateKey string) (nostr.Event, error) {
	if privateKey == "" {
		return nostr.Event{}, errors.New("missing server private key for relay list")
	}
	tags := make(nostr.Tags, 0, len(relayURLs))
	for _, u := range relayURLs {
		if u != "" {
			tags = append(tags, nostr.Tag{"r", u})
		}
	}
	event := nostr.Event{
		Kind:      KindRelayList,
		CreatedAt: nostr.Now(),
		Content:   "",
		Tags:      tags,
	}
	if err := event.Sign(privateKey); err != nil {
		return nostr.Event{}, err
	}
	return event, nil
}

// BuildAppHandler creates and signs a kind 31990 NIP-89 app handler information event.
func BuildAppHandler(info ServerInfo, privateKey string) (nostr.Event, error) {
	if privateKey == "" {
		return nostr.Event{}, errors.New("missing server private key for app handler")
	}
	appMeta := map[string]string{
		"name": info.Name,
	}
	if info.Instructions != "" {
		appMeta["about"] = info.Instructions
	}
	if info.Website != "" {
		appMeta["website"] = info.Website
	}
	rawContent, err := json.Marshal(appMeta)
	if err != nil {
		return nostr.Event{}, err
	}

	tags := nostr.Tags{
		{"d", info.Name},
		{"k", "25910"},
	}
	event := nostr.Event{
		Kind:      KindAppHandler,
		CreatedAt: nostr.Now(),
		Content:   string(rawContent),
		Tags:      tags,
	}
	if err := event.Sign(privateKey); err != nil {
		return nostr.Event{}, err
	}
	return event, nil
}

// BuildDeletion creates and signs a kind 5 NIP-09 deletion event for previously published event IDs.
func BuildDeletion(eventIDs []string, reason string, privateKey string) (nostr.Event, error) {
	if privateKey == "" {
		return nostr.Event{}, errors.New("missing server private key for deletion")
	}
	tags := make(nostr.Tags, 0, len(eventIDs))
	for _, id := range eventIDs {
		if id != "" {
			tags = append(tags, nostr.Tag{"e", id})
		}
	}
	event := nostr.Event{
		Kind:      KindDeletion,
		CreatedAt: nostr.Now(),
		Content:   reason,
		Tags:      tags,
	}
	if err := event.Sign(privateKey); err != nil {
		return nostr.Event{}, err
	}
	return event, nil
}

// BuildAnnouncements generates the complete set of discovery events (11316, 11317, 10002, 31990).
func BuildAnnouncements(options AnnouncementOptions, tools []ToolDefinition, privateKey string) ([]nostr.Event, error) {
	announcement, err := BuildServerAnnouncement(options, privateKey)
	if err != nil {
		return nil, err
	}
	toolsList, err := BuildToolsList(tools, privateKey)
	if err != nil {
		return nil, err
	}
	events := []nostr.Event{announcement, toolsList}

	if len(options.RelayURLs) > 0 {
		relayList, err := BuildRelayList(options.RelayURLs, privateKey)
		if err != nil {
			return nil, err
		}
		events = append(events, relayList)
	}

	appHandler, err := BuildAppHandler(options.ServerInfo, privateKey)
	if err != nil {
		return nil, err
	}
	events = append(events, appHandler)

	return events, nil
}
