package model

import "time"

// AdsProviderSetting stores the singleton site-wide ads provider configuration.
type AdsProviderSetting struct {
	ID         string    `gorm:"column:id;primaryKey;type:text"`
	ConfigJSON string    `gorm:"column:config_json;type:text;not null"`
	Version    uint64    `gorm:"column:version;type:bigint;not null"`
	UpdatedBy  string    `gorm:"column:updated_by;type:text;not null;default:''"`
	CreatedAt  time.Time `gorm:"column:created_at;not null;autoCreateTime"`
	UpdatedAt  time.Time `gorm:"column:updated_at;not null;autoUpdateTime"`
}

func (AdsProviderSetting) TableName() string { return "ads_provider_settings" }
