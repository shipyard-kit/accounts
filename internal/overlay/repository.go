package overlay

import (
	"errors"
	"time"

	"gorm.io/gorm"
)

// The repository deliberately stores only token digests. Raw join tokens,
// device credentials, enrollment bearers, and client private keys never enter
// these models.
type NetworkRecord struct {
	ID                      string    `gorm:"column:id;type:text;primaryKey"`
	DisplayName             string    `gorm:"column:display_name;type:text;not null"`
	CIDR                    string    `gorm:"column:cidr;type:text;not null"`
	GatewayID               string    `gorm:"column:gateway_id;type:text;not null"`
	GatewayWireGuardKey     string    `gorm:"column:gateway_wireguard_key;type:text;not null"`
	GatewayWireGuardAddress string    `gorm:"column:gateway_wireguard_address;type:text;not null;default:''"`
	GatewayEndpointHost     string    `gorm:"column:gateway_endpoint_host;type:text;not null"`
	GatewayEndpointPort     int       `gorm:"column:gateway_endpoint_port;not null"`
	TransportServerName     string    `gorm:"column:transport_server_name;type:text;not null"`
	TransportPort           int       `gorm:"column:transport_port;not null"`
	TransportAuthID         string    `gorm:"column:transport_auth_id;type:text;not null"`
	TransportKind           string    `gorm:"column:transport_kind;type:text;not null;default:'vless-xhttp'"`
	TransportPath           string    `gorm:"column:transport_path;type:text;not null;default:'/xconnect'"`
	TransportMode           string    `gorm:"column:transport_mode;type:text;not null;default:'auto'"`
	TransportHost           string    `gorm:"column:transport_host;type:text;not null;default:''"`
	GatewayFrontend         string    `gorm:"column:gateway_frontend;type:text;not null;default:''"`
	GatewayListenSocket     string    `gorm:"column:gateway_listen_socket;type:text;not null;default:''"`
	ConnectionMode          string    `gorm:"column:connection_mode;type:text;not null;default:'wg_vless_l3'"`
	OwnerUserID             string    `gorm:"column:owner_user_id;type:text;index"`
	PolicyJSON              string    `gorm:"column:policy_json;type:text;not null;default:''"`
	ConfigGeneration        uint64    `gorm:"column:config_generation;not null;default:1"`
	CreatedAt               time.Time `gorm:"column:created_at;not null;autoCreateTime"`
	UpdatedAt               time.Time `gorm:"column:updated_at;not null;autoUpdateTime"`
}

func (NetworkRecord) TableName() string { return "overlay_networks" }

type InviteRecord struct {
	ID            string     `gorm:"column:id;type:text;primaryKey"`
	NetworkID     string     `gorm:"column:network_id;type:text;not null;index"`
	TokenHash     string     `gorm:"column:token_hash;type:text;not null;uniqueIndex"`
	DeviceID      string     `gorm:"column:device_id;type:text"`
	Platform      string     `gorm:"column:platform;type:text"`
	Role          string     `gorm:"column:role;type:text;not null;default:'one'"`
	ExpiresAt     time.Time  `gorm:"column:expires_at;not null;index"`
	RemainingUses int        `gorm:"column:remaining_uses;not null"`
	ConsumedAt    *time.Time `gorm:"column:consumed_at"`
	CreatedAt     time.Time  `gorm:"column:created_at;not null;autoCreateTime"`
}

func (InviteRecord) TableName() string { return "overlay_invites" }

type DeviceRecord struct {
	ID string `gorm:"column:id;type:text;primaryKey"`
	// UserUUID preserves the original Accounts overlay_devices ownership
	// contract. UAT and production already require this UUID column, while the
	// formal Zero API uses UserID for explicit per-user queries. New Zero
	// devices therefore dual-write both representations of the same owner.
	UserUUID           string     `gorm:"column:user_uuid;type:uuid;not null;primaryKey"`
	UserID             string     `gorm:"column:user_id;type:text;index"`
	NetworkID          string     `gorm:"column:network_id;type:text;not null;index"`
	Role               string     `gorm:"column:role;type:text;not null;default:'one';index"`
	Name               string     `gorm:"column:name;type:text;not null"`
	Platform           string     `gorm:"column:platform;type:text;not null"`
	Hostname           string     `gorm:"column:hostname;type:text;not null"`
	WireGuardPublicKey string     `gorm:"column:wireguard_public_key;type:text;not null"`
	WireGuardAddress   string     `gorm:"column:wireguard_address;type:text;not null"`
	Status             string     `gorm:"column:status;type:text;not null;index"`
	LastSeenAt         *time.Time `gorm:"column:last_seen_at"`
	CreatedAt          time.Time  `gorm:"column:created_at;not null;autoCreateTime"`
	UpdatedAt          time.Time  `gorm:"column:updated_at;not null;autoUpdateTime"`
}

func (DeviceRecord) TableName() string { return "overlay_devices" }

type CredentialRecord struct {
	ID           string     `gorm:"column:id;type:text;primaryKey"`
	DeviceID     string     `gorm:"column:device_id;type:text;not null;index"`
	CredentialID string     `gorm:"column:credential_id;type:text;not null;uniqueIndex"`
	TokenHash    string     `gorm:"column:token_hash;type:text;not null;uniqueIndex"`
	IssuedAt     time.Time  `gorm:"column:issued_at;not null"`
	ExpiresAt    time.Time  `gorm:"column:expires_at;not null;index"`
	RevokedAt    *time.Time `gorm:"column:revoked_at"`
	CreatedAt    time.Time  `gorm:"column:created_at;not null;autoCreateTime"`
}

func (CredentialRecord) TableName() string { return "overlay_device_credentials" }

type EnrollmentRecord struct {
	ID         string     `gorm:"column:id;type:text;primaryKey"`
	DeviceID   string     `gorm:"column:device_id;type:text;not null;index"`
	TokenHash  string     `gorm:"column:token_hash;type:text;not null;uniqueIndex"`
	IssuedAt   time.Time  `gorm:"column:issued_at;not null"`
	ExpiresAt  time.Time  `gorm:"column:expires_at;not null;index"`
	ConsumedAt *time.Time `gorm:"column:consumed_at"`
	CreatedAt  time.Time  `gorm:"column:created_at;not null;autoCreateTime"`
}

func (EnrollmentRecord) TableName() string { return "overlay_enrollment_sessions" }

type AckRecord struct {
	ID         string    `gorm:"column:id;type:text;primaryKey"`
	DeviceID   string    `gorm:"column:device_id;type:text;not null;index"`
	NetworkID  string    `gorm:"column:network_id;type:text;not null;index"`
	Generation uint64    `gorm:"column:generation;not null"`
	ConfigID   string    `gorm:"column:config_id;type:text;not null"`
	AppliedAt  time.Time `gorm:"column:applied_at;not null"`
	ReceivedAt time.Time `gorm:"column:received_at;not null"`
}

func (AckRecord) TableName() string { return "overlay_signed_config_acks" }

// RegistrationRecord stores a requested One identity before owner approval.
// The raw token is returned once and never persists; the public key is a
// declaration, not hardware attestation.
type RegistrationRecord struct {
	ID                            string     `gorm:"column:id;type:text;primaryKey"`
	NetworkID                     string     `gorm:"column:network_id;type:text;not null;index"`
	OwnerUserID                   string     `gorm:"column:owner_user_id;type:text;not null;index"`
	DeviceID                      string     `gorm:"column:device_id;type:text;not null;index"`
	Name                          string     `gorm:"column:name;type:text;not null;default:''"`
	Hostname                      string     `gorm:"column:hostname;type:text;not null;default:''"`
	Platform                      string     `gorm:"column:platform;type:text;not null"`
	WireGuardPublicKey            string     `gorm:"column:wireguard_public_key;type:text;not null"`
	WireGuardPublicKeyFingerprint string     `gorm:"column:wireguard_public_key_fingerprint;type:text;not null;index"`
	TokenHash                     string     `gorm:"column:token_hash;type:text;not null;uniqueIndex"`
	Status                        string     `gorm:"column:status;type:text;not null;index"`
	ExpiresAt                     time.Time  `gorm:"column:expires_at;not null;index"`
	ApprovedAt                    *time.Time `gorm:"column:approved_at"`
	RejectedAt                    *time.Time `gorm:"column:rejected_at"`
	ConsumedAt                    *time.Time `gorm:"column:consumed_at"`
	CreatedAt                     time.Time  `gorm:"column:created_at;not null;autoCreateTime;index"`
	UpdatedAt                     time.Time  `gorm:"column:updated_at;not null;autoUpdateTime"`
}

func (RegistrationRecord) TableName() string { return "overlay_registrations" }

type DeviceTelemetryRecord struct {
	NetworkID         string     `gorm:"column:network_id;type:text;primaryKey"`
	DeviceID          string     `gorm:"column:device_id;type:text;primaryKey"`
	Role              string     `gorm:"column:role;type:text;not null;default:'one';index"`
	Healthy           bool       `gorm:"column:healthy;not null;default:false"`
	ConnectionMode    string     `gorm:"column:connection_mode;type:text;not null;default:''"`
	AppliedConfigID   string     `gorm:"column:applied_config_id;type:text;not null;default:''"`
	AppliedGeneration uint64     `gorm:"column:applied_generation;not null;default:0"`
	ActivePath        string     `gorm:"column:active_path;type:text;not null;default:''"`
	Endpoint          string     `gorm:"column:endpoint;type:text;not null;default:''"`
	RTTMillis         int64      `gorm:"column:rtt_ms;not null;default:0"`
	RxBytes           uint64     `gorm:"column:rx_bytes;not null;default:0"`
	TxBytes           uint64     `gorm:"column:tx_bytes;not null;default:0"`
	InternetRxBytes   uint64     `gorm:"column:internet_rx_bytes;not null;default:0"`
	InternetTxBytes   uint64     `gorm:"column:internet_tx_bytes;not null;default:0"`
	PrivateRxBytes    uint64     `gorm:"column:private_rx_bytes;not null;default:0"`
	PrivateTxBytes    uint64     `gorm:"column:private_tx_bytes;not null;default:0"`
	LatestHandshakeAt *time.Time `gorm:"column:latest_handshake_at"`
	PeersJSON         string     `gorm:"column:peers_json;type:text;not null;default:'[]'"`
	TopAppsJSON       string     `gorm:"column:top_apps_json;type:text;not null;default:'[]'"`
	SampledAt         time.Time  `gorm:"column:sampled_at;not null"`
	UpdatedAt         time.Time  `gorm:"column:updated_at;not null;autoUpdateTime"`
}

func (DeviceTelemetryRecord) TableName() string { return "overlay_device_telemetry" }

type NetworkMemberRecord struct {
	ID        string    `gorm:"column:id;type:text;primaryKey"`
	NetworkID string    `gorm:"column:network_id;type:text;not null;uniqueIndex:idx_overlay_network_member"`
	UserID    string    `gorm:"column:user_id;type:text;not null;uniqueIndex:idx_overlay_network_member"`
	Email     string    `gorm:"column:email;type:text;not null;default:''"`
	CreatedBy string    `gorm:"column:created_by;type:text;not null;default:''"`
	CreatedAt time.Time `gorm:"column:created_at;not null;autoCreateTime"`
}

func (NetworkMemberRecord) TableName() string { return "overlay_network_members" }


func AutoMigrate(db *gorm.DB) error {
	if db == nil {
		return errors.New("overlay migration requires a database")
	}
	return db.AutoMigrate(&NetworkRecord{}, &InviteRecord{}, &DeviceRecord{}, &CredentialRecord{}, &EnrollmentRecord{}, &AckRecord{}, &RegistrationRecord{}, &DeviceTelemetryRecord{}, &NetworkMemberRecord{})
}
