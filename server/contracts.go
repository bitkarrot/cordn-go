package server

type NostrEvent struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int64      `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

type PublishKeyPackageInput struct {
	Ref string `json:"kp_ref"`
	B64 string `json:"kp_64"`
}

type PublishKeyPackageOutput struct {
	Ref        string `json:"kp_ref"`
	LastResort bool   `json:"last_resort"`
	At         int64  `json:"at"`
}

type ConsumeKeyPackageInput struct {
	ID string `json:"id"`
}

type ConsumedKeyPackage struct {
	Pubkey     string     `json:"pk"`
	Ref        string     `json:"kp_ref"`
	LastResort bool       `json:"last_resort"`
	At         int64      `json:"at"`
	Event      NostrEvent `json:"event"`
}

type ConsumeKeyPackageOutput struct {
	KeyPackage *ConsumedKeyPackage `json:"keyPackage"`
}

type AvailableKeyPackage struct {
	Pubkey     string `json:"pk"`
	Ref        string `json:"kp_ref"`
	LastResort bool   `json:"last_resort"`
	At         int64  `json:"at"`
}

type ListKeyPackagesInput struct {
	Search []string `json:"search,omitempty"`
	Cursor *string  `json:"cursor,omitempty"`
	Limit  *int     `json:"limit,omitempty"`
}

type ListKeyPackagesNext struct {
	Search []string `json:"search,omitempty"`
	Cursor string   `json:"cursor"`
	Limit  int      `json:"limit"`
}

type ListKeyPackagesOutput struct {
	KeyPackages []AvailableKeyPackage `json:"keyPackages"`
	Next        *ListKeyPackagesNext  `json:"next,omitempty"`
}

type RemoveKeyPackagesInput struct {
	Refs []string `json:"kp_refs"`
}

type RemoveKeyPackagesOutput struct {
	Refs []string `json:"kp_refs"`
}

type PendingWelcome struct {
	Ref   string `json:"kp_ref"`
	B64   string `json:"welcome_64"`
	At    int64  `json:"at"`
	After *int64 `json:"after,omitempty"`
}

type WelcomeRef struct {
	Ref string `json:"kp_ref"`
	At  int64  `json:"at"`
}

type FetchWelcomesInput struct {
	Consumed []WelcomeRef `json:"consumed,omitempty"`
	Cursor   *string      `json:"cursor,omitempty"`
	Limit    *int         `json:"limit,omitempty"`
}

type FetchWelcomesNext struct {
	Cursor string `json:"cursor"`
	Limit  int    `json:"limit"`
}

type FetchWelcomesOutput struct {
	Welcomes []PendingWelcome   `json:"welcomes"`
	Next     *FetchWelcomesNext `json:"next,omitempty"`
}

type StoreWelcomeInput struct {
	Target string `json:"target_pk"`
	Ref    string `json:"kp_ref"`
	B64    string `json:"welcome_64"`
	After  *int64 `json:"after,omitempty"`
}

type StoreWelcomeOutput struct {
	At int64 `json:"at"`
}

type StoreJoinRequestInput struct {
	GroupID string `json:"gid"`
	Ref     string `json:"kp_ref"`
}

type StoreJoinRequestOutput struct {
	At int64 `json:"at"`
}

type JoinRequestRef struct {
	Pubkey string `json:"pk"`
	At     int64  `json:"at"`
}

type JoinRequestGroupInput struct {
	GroupID string  `json:"gid"`
	Cursor  *string `json:"cursor,omitempty"`
}

type JoinRequestGroupRef struct {
	GroupID string `json:"gid"`
	Pubkey  string `json:"pk"`
	At      int64  `json:"at"`
}

type FetchJoinRequestsInput struct {
	Groups   []JoinRequestGroupInput `json:"groups"`
	Consumed []JoinRequestGroupRef   `json:"consumed,omitempty"`
	Limit    *int                    `json:"limit,omitempty"`
}

type JoinRequest struct {
	Pubkey  string `json:"pk"`
	Ref     string `json:"kp_ref"`
	At      int64  `json:"at"`
	GroupID string `json:"gid"`
}

type FetchJoinRequestsNext struct {
	Groups []JoinRequestGroupInput `json:"groups"`
	Limit  int                     `json:"limit"`
}

type FetchJoinRequestsOutput struct {
	Requests []JoinRequest          `json:"requests"`
	Next     *FetchJoinRequestsNext `json:"next,omitempty"`
}

type PostMessageInput struct {
	B64     string `json:"msg_64"`
	GroupID string `json:"gid"`
}

type PostMessageOutput struct {
	Cursor  int64  `json:"cursor"`
	GroupID string `json:"gid"`
	At      int64  `json:"at"`
}

type GroupInput struct {
	GroupID string `json:"gid"`
	After   *int64 `json:"after,omitempty"`
	Before  *int64 `json:"before,omitempty"`
}

type GroupMessage struct {
	Cursor  int64  `json:"cursor"`
	GroupID string `json:"gid"`
	B64     string `json:"msg_64"`
	At      int64  `json:"at"`
}

type FetchMessagesInput struct {
	Groups []GroupInput `json:"groups"`
	Limit  *int         `json:"limit,omitempty"`
}

type FetchMessagesOutput struct {
	Messages []GroupMessage      `json:"messages"`
	Next     *FetchMessagesInput `json:"next,omitempty"`
}

type SubscribeMessagesInput struct {
	Groups []GroupInput `json:"groups"`
}

type SubscribeMessagesOutput struct {
	Subscribed bool     `json:"subscribed"`
	Groups     []string `json:"groups"`
}
