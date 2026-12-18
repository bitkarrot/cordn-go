package cordn

import (
	"encoding/json"
	"errors"
)

var ErrTooManyJoinRequests = errors.New("Too many pending join requests for this group")

// The coordinator stores MLS bytes verbatim. Sequence is storage insertion
// order, not a delivery cursor.
type KeyPackage struct {
	Sequence         int64
	StablePubkey     string
	Ref              string
	Bytes            []byte
	LastResort       bool
	PublishedAt      int64
	PublicationEvent json.RawMessage
}

// KeyPackageMetadata is the listing projection. It deliberately omits MLS
// bytes and the signed publication event.
type KeyPackageMetadata struct {
	Sequence     int64
	StablePubkey string
	Ref          string
	LastResort   bool
	PublishedAt  int64
}

type Welcome struct {
	Sequence        int64
	TargetPubkey    string
	KeyPackageRef   string
	Bytes           []byte
	CreatedAt       int64
	JoinAfterCursor *int64
}

type WelcomeRef struct {
	KeyPackageRef string
	CreatedAt     int64
}

type JoinRequest struct {
	Sequence        int64
	GroupID         string
	RequesterPubkey string
	KeyPackageRef   string
	CreatedAt       int64
}

type JoinRequestRef struct {
	RequesterPubkey string
	CreatedAt       int64
}

type JoinRequestWithGroupRef struct {
	GroupID         string
	RequesterPubkey string
	CreatedAt       int64
}

type GroupMessage struct {
	Cursor    int64
	GroupID   string
	Bytes     []byte
	CreatedAt int64
}

// FetchGroupMessagesInput is the group-scoped core fetch/subscription input.
type FetchGroupMessagesInput struct {
	GroupID     string
	AfterCursor *int64
}

// Storage is owned by a single coordinator. Implementations serialize
// read/decide/write operations and allocate group cursors transactionally.
type Storage interface {
	PublishKeyPackage(KeyPackage) (KeyPackage, error)
	ListKeyPackages(string) ([]KeyPackage, error)
	ListAllKeyPackages([]string) ([]KeyPackageMetadata, error)
	ListKeyPackagesPage(int64, int64, []string, int, bool) ([]KeyPackageMetadata, error)
	LastKeyPackageSequence() (int64, error)
	GetKeyPackage(string) (*KeyPackage, error)
	RemoveKeyPackage(string) (*KeyPackage, error)
	ConsumeKeyPackage(string) (*KeyPackage, error)
	StoreWelcome(Welcome) (Welcome, error)
	FetchWelcomes(string, []WelcomeRef) ([]Welcome, error)
	AckWelcomes(string, []WelcomeRef) error
	ListWelcomesPage(string, int64, int64, int) ([]Welcome, error)
	LastWelcomeSequence(string) (int64, error)
	StoreJoinRequest(JoinRequest) (JoinRequest, error)
	FetchJoinRequests(string, []JoinRequestRef) ([]JoinRequest, error)
	FetchManyJoinRequests([]string, []JoinRequestWithGroupRef) ([]JoinRequest, error)
	AckJoinRequests(string, []JoinRequestRef) error
	ListJoinRequestsPage(string, int64, int64, int) ([]JoinRequest, error)
	LastJoinRequestSequence(string) (int64, error)
	AppendGroupMessage(string, []byte, int64) (GroupMessage, error)
	FetchGroupMessages(string, int64) ([]GroupMessage, error)
	FetchGroupMessagesLimit(string, int64, int) ([]GroupMessage, error)
	ListGroupMessagesPage(string, int64, int64, int) ([]GroupMessage, error)
	LastGroupCursor(string) (int64, error)
	Close() error
}
