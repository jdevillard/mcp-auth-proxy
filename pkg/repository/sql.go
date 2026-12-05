package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ory/fosite"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/models"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type sqlRepository struct {
	db *gorm.DB
}

type authorizeCodeSession struct {
	Code      string `gorm:"primaryKey;size:512"`
	Request   []byte `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type accessTokenSession struct {
	Signature string `gorm:"primaryKey;size:512"`
	Request   []byte `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type refreshTokenSession struct {
	Signature       string `gorm:"primaryKey;size:512"`
	AccessSignature string `gorm:"size:512"`
	Request         []byte `gorm:"not null"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type clientRecord struct {
	ID        string `gorm:"primaryKey;size:512"`
	Client    []byte `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type pkceRequestSession struct {
	Signature string `gorm:"primaryKey;size:512"`
	Request   []byte `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type authorizeRequestRecord struct {
	RequestID string `gorm:"primaryKey;size:512"`
	Request   []byte `gorm:"not null"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

type deviceAuthorizationRecord struct {
	CodeHash     string `gorm:"primaryKey;size:512"`
	UserCode     string `gorm:"uniqueIndex;size:64"`
	RequestID    string `gorm:"size:512"`
	ClientID     string `gorm:"size:512"`
	Scopes       []byte `gorm:"not null"`
	Audience     []byte `gorm:"not null"`
	Status       string `gorm:"size:32;index"`
	SessionData  []byte
	CreatedAt    time.Time
	ExpiresAt    time.Time `gorm:"index"`
	LastPolledAt time.Time
	PollInterval int64
}

func NewSQLRepository(driver string, dsn string) (Repository, error) {
	if driver == "" {
		return nil, fmt.Errorf("driver must not be empty")
	}
	if dsn == "" {
		return nil, fmt.Errorf("dsn must not be empty")
	}

	var dialector gorm.Dialector
	switch strings.ToLower(driver) {
	case "sqlite":
		dialector = sqlite.Open(dsn)
	case "postgres", "postgresql":
		dialector = postgres.Open(dsn)
	case "mysql":
		dialector = mysql.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported driver: %s", driver)
	}

	db, err := gorm.Open(dialector, &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("failed to connect database: %w", err)
	}

	if err := db.AutoMigrate(
		&authorizeCodeSession{},
		&accessTokenSession{},
		&refreshTokenSession{},
		&clientRecord{},
		&pkceRequestSession{},
		&authorizeRequestRecord{},
		&deviceAuthorizationRecord{},
	); err != nil {
		return nil, fmt.Errorf("failed to migrate schema: %w", err)
	}

	return &sqlRepository{db: db}, nil
}

func (r *sqlRepository) CreateAuthorizeCodeSession(ctx context.Context, code string, fositeReq fosite.Requester) error {
	data, err := marshalRequest(fositeReq)
	if err != nil {
		return err
	}

	session := authorizeCodeSession{
		Code:    code,
		Request: data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&session).Error
}

func (r *sqlRepository) GetAuthorizeCodeSession(ctx context.Context, code string, sess fosite.Session) (fosite.Requester, error) {
	var session authorizeCodeSession
	if err := r.db.WithContext(ctx).First(&session, "code = ?", code).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load authorize code session: %w", err)
	}

	return unmarshalRequest(session.Request, sess)
}

func (r *sqlRepository) InvalidateAuthorizeCodeSession(ctx context.Context, code string) error {
	return r.db.WithContext(ctx).Delete(&authorizeCodeSession{}, "code = ?", code).Error
}

func (r *sqlRepository) CreateAccessTokenSession(ctx context.Context, signature string, fositeReq fosite.Requester) error {
	data, err := marshalRequest(fositeReq)
	if err != nil {
		return err
	}

	session := accessTokenSession{
		Signature: signature,
		Request:   data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&session).Error
}

func (r *sqlRepository) GetAccessTokenSession(ctx context.Context, signature string, sess fosite.Session) (fosite.Requester, error) {
	var session accessTokenSession
	if err := r.db.WithContext(ctx).First(&session, "signature = ?", signature).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load access token session: %w", err)
	}

	return unmarshalRequest(session.Request, sess)
}

func (r *sqlRepository) DeleteAccessTokenSession(ctx context.Context, signature string) error {
	return r.db.WithContext(ctx).Delete(&accessTokenSession{}, "signature = ?", signature).Error
}

func (r *sqlRepository) CreateRefreshTokenSession(ctx context.Context, signature string, accessSignature string, req fosite.Requester) error {
	data, err := marshalRequest(req)
	if err != nil {
		return err
	}

	session := refreshTokenSession{
		Signature:       signature,
		AccessSignature: accessSignature,
		Request:         data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&session).Error
}

func (r *sqlRepository) GetRefreshTokenSession(ctx context.Context, signature string, sess fosite.Session) (fosite.Requester, error) {
	var session refreshTokenSession
	if err := r.db.WithContext(ctx).First(&session, "signature = ?", signature).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load refresh token session: %w", err)
	}

	var req models.Request
	if err := json.Unmarshal(session.Request, &req); err != nil {
		return nil, fmt.Errorf("failed to decode refresh token session: %w", err)
	}
	fositeReq, err := unmarshalRequest(session.Request, sess)
	if err != nil {
		return nil, err
	}
	if isRotatedBeyondGracePeriod(req.RotatedAt) {
		return fositeReq, fosite.ErrInactiveToken
	}
	return fositeReq, nil
}

func (r *sqlRepository) DeleteRefreshTokenSession(ctx context.Context, signature string) error {
	return r.db.WithContext(ctx).Delete(&refreshTokenSession{}, "signature = ?", signature).Error
}

func (r *sqlRepository) RotateRefreshToken(ctx context.Context, requestID string, signature string) error {
	for {
		var session refreshTokenSession
		if err := r.db.WithContext(ctx).First(&session, "signature = ?", signature).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fosite.ErrNotFound
			}
			return err
		}
		var req models.Request
		if err := json.Unmarshal(session.Request, &req); err != nil {
			return err
		}
		if !req.RotatedAt.IsZero() {
			return nil
		}
		req.RotatedAt = time.Now().UTC()
		data, err := json.Marshal(req)
		if err != nil {
			return err
		}
		result := r.db.WithContext(ctx).Model(&refreshTokenSession{}).
			Where("signature = ? AND request = ?", signature, session.Request).Update("request", data)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			return nil
		}
	}

}

func (r *sqlRepository) RevokeRefreshToken(ctx context.Context, requestID string) error {
	return r.revokeSessions(ctx, requestID, true)
}

func (r *sqlRepository) RevokeAccessToken(ctx context.Context, requestID string) error {
	return r.revokeSessions(ctx, requestID, false)
}

// Scan serialized requests so sessions created before this fix are also revoked.
func (r *sqlRepository) revokeSessions(ctx context.Context, requestID string, refresh bool) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if refresh {
			var sessions []refreshTokenSession
			if err := tx.Find(&sessions).Error; err != nil {
				return err
			}
			for _, session := range sessions {
				var req models.Request
				if err := json.Unmarshal(session.Request, &req); err != nil {
					return err
				}
				if req.ID == requestID {
					if err := tx.Delete(&refreshTokenSession{}, "signature = ?", session.Signature).Error; err != nil {
						return err
					}
				}
			}
		} else {
			var sessions []accessTokenSession
			if err := tx.Find(&sessions).Error; err != nil {
				return err
			}
			for _, session := range sessions {
				var req models.Request
				if err := json.Unmarshal(session.Request, &req); err != nil {
					return err
				}
				if req.ID == requestID {
					if err := tx.Delete(&accessTokenSession{}, "signature = ?", session.Signature).Error; err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

func (r *sqlRepository) RegisterClient(ctx context.Context, fositeClient fosite.Client) error {
	data, err := marshalClient(fositeClient)
	if err != nil {
		return err
	}

	record := clientRecord{
		ID:     fositeClient.GetID(),
		Client: data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&record).Error
}

func (r *sqlRepository) GetClient(ctx context.Context, id string) (fosite.Client, error) {
	var record clientRecord
	if err := r.db.WithContext(ctx).First(&record, "id = ?", id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load client: %w", err)
	}

	return unmarshalClient(record.Client)
}

func (r *sqlRepository) ClientAssertionJWTValid(ctx context.Context, jti string) error {
	return errors.New("not implemented")
}

func (r *sqlRepository) SetClientAssertionJWT(ctx context.Context, jti string, exp time.Time) error {
	return errors.New("not implemented")
}

func (r *sqlRepository) CreatePKCERequestSession(ctx context.Context, signature string, req fosite.Requester) error {
	data, err := marshalRequest(req)
	if err != nil {
		return err
	}

	session := pkceRequestSession{
		Signature: signature,
		Request:   data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&session).Error
}

func (r *sqlRepository) GetPKCERequestSession(ctx context.Context, signature string, sess fosite.Session) (fosite.Requester, error) {
	var session pkceRequestSession
	if err := r.db.WithContext(ctx).First(&session, "signature = ?", signature).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load pkce request session: %w", err)
	}

	return unmarshalRequest(session.Request, sess)
}

func (r *sqlRepository) DeletePKCERequestSession(ctx context.Context, signature string) error {
	return r.db.WithContext(ctx).Delete(&pkceRequestSession{}, "signature = ?", signature).Error
}

func (r *sqlRepository) CreateAuthorizeRequest(ctx context.Context, fositeAR fosite.AuthorizeRequester) error {
	data, err := marshalAuthorizeRequest(fositeAR)
	if err != nil {
		return err
	}

	record := authorizeRequestRecord{
		RequestID: fositeAR.GetID(),
		Request:   data,
	}

	return r.db.WithContext(ctx).
		Clauses(clause.OnConflict{UpdateAll: true}).
		Create(&record).Error
}

func (r *sqlRepository) GetAuthorizeRequest(ctx context.Context, requestID string) (fosite.AuthorizeRequester, error) {
	var record authorizeRequestRecord
	if err := r.db.WithContext(ctx).First(&record, "request_id = ?", requestID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fosite.ErrNotFound
		}
		return nil, fmt.Errorf("failed to load authorize request: %w", err)
	}

	return unmarshalAuthorizeRequest(record.Request)
}

func (r *sqlRepository) DeleteAuthorizeRequest(ctx context.Context, requestID string) error {
	return r.db.WithContext(ctx).Delete(&authorizeRequestRecord{}, "request_id = ?", requestID).Error
}

func (r *sqlRepository) CreateDeviceAuthorization(ctx context.Context, authorization *DeviceAuthorization) error {
	scopes, err := json.Marshal(authorization.Scopes)
	if err != nil {
		return err
	}
	audience, err := json.Marshal(authorization.Audience)
	if err != nil {
		return err
	}
	record := deviceAuthorizationRecord{
		CodeHash:     authorization.CodeHash,
		UserCode:     authorization.UserCode,
		RequestID:    authorization.RequestID,
		ClientID:     authorization.ClientID,
		Scopes:       scopes,
		Audience:     audience,
		Status:       string(authorization.Status),
		SessionData:  authorization.SessionData,
		CreatedAt:    authorization.CreatedAt,
		ExpiresAt:    authorization.ExpiresAt,
		LastPolledAt: authorization.LastPolledAt,
		PollInterval: authorization.PollInterval,
	}
	err = r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("expires_at <= ?", time.Now().UTC()).Delete(&deviceAuthorizationRecord{}).Error; err != nil {
			return err
		}
		return tx.Create(&record).Error
	})
	if err != nil {
		var existing int64
		if queryErr := r.db.WithContext(ctx).Model(&deviceAuthorizationRecord{}).
			Where("code_hash = ? OR user_code = ?", authorization.CodeHash, authorization.UserCode).
			Count(&existing).Error; queryErr == nil && existing > 0 {
			return ErrDeviceAuthorizationConflict
		}
		return err
	}
	return nil
}

func (r *sqlRepository) GetDeviceAuthorizationByCode(ctx context.Context, codeHash string) (*DeviceAuthorization, error) {
	var record deviceAuthorizationRecord
	if err := r.db.WithContext(ctx).First(&record, "code_hash = ?", codeHash).Error; err != nil {
		return nil, deviceAuthorizationStorageError(err)
	}
	return record.toDeviceAuthorization()
}

func (r *sqlRepository) GetDeviceAuthorizationByUserCode(ctx context.Context, userCode string) (*DeviceAuthorization, error) {
	var record deviceAuthorizationRecord
	if err := r.db.WithContext(ctx).First(&record, "user_code = ?", userCode).Error; err != nil {
		return nil, deviceAuthorizationStorageError(err)
	}
	return record.toDeviceAuthorization()
}

func (r *sqlRepository) AuthorizeDeviceAuthorization(ctx context.Context, userCode string, sessionData json.RawMessage) error {
	return r.transitionDeviceAuthorization(ctx, userCode, DeviceAuthorizationAuthorized, sessionData)
}

func (r *sqlRepository) DenyDeviceAuthorization(ctx context.Context, userCode string) error {
	return r.transitionDeviceAuthorization(ctx, userCode, DeviceAuthorizationDenied, nil)
}

func (r *sqlRepository) PollDeviceAuthorization(ctx context.Context, codeHash string, now time.Time) (*DeviceAuthorization, bool, error) {
	var result *DeviceAuthorization
	slowDown := false
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var record deviceAuthorizationRecord
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&record, "code_hash = ?", codeHash).Error; err != nil {
			return deviceAuthorizationStorageError(err)
		}
		authorization, err := record.toDeviceAuthorization()
		if err != nil {
			return err
		}
		if authorization.Status == DeviceAuthorizationPending {
			updates := map[string]any{"last_polled_at": now}
			if !authorization.LastPolledAt.IsZero() && now.Before(authorization.LastPolledAt.Add(time.Duration(authorization.PollInterval)*time.Second)) {
				authorization.PollInterval += 5
				updates["poll_interval"] = authorization.PollInterval
				slowDown = true
			}
			authorization.LastPolledAt = now
			if err := tx.Model(&record).Updates(updates).Error; err != nil {
				return err
			}
		}
		result = authorization
		return nil
	})
	return result, slowDown, err
}

func (r *sqlRepository) CompleteDeviceAuthorization(ctx context.Context, codeHash string, now time.Time, accessSignature, refreshSignature string, requester fosite.Requester) error {
	requestData, err := marshalRequest(requester)
	if err != nil {
		return err
	}
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		updated := tx.Model(&deviceAuthorizationRecord{}).
			Where("code_hash = ? AND status = ? AND expires_at > ?", codeHash, DeviceAuthorizationAuthorized, now).
			Update("status", DeviceAuthorizationConsumed)
		if updated.Error != nil {
			return updated.Error
		}
		if updated.RowsAffected != 1 {
			var record deviceAuthorizationRecord
			if err := tx.First(&record, "code_hash = ?", codeHash).Error; err != nil {
				return deviceAuthorizationStorageError(err)
			}
			if !record.ExpiresAt.After(now) {
				return ErrDeviceAuthorizationExpired
			}
			return fosite.ErrNotFound
		}
		accessSession := accessTokenSession{
			Signature: accessSignature,
			Request:   requestData,
		}
		if err := tx.Create(&accessSession).Error; err != nil {
			return err
		}
		if refreshSignature != "" {
			refreshSession := refreshTokenSession{
				Signature:       refreshSignature,
				AccessSignature: accessSignature,
				Request:         requestData,
			}
			if err := tx.Create(&refreshSession).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *sqlRepository) transitionDeviceAuthorization(ctx context.Context, userCode string, status DeviceAuthorizationStatus, sessionData json.RawMessage) error {
	updated := r.db.WithContext(ctx).Model(&deviceAuthorizationRecord{}).
		Where("user_code = ? AND status = ? AND expires_at > ?", userCode, DeviceAuthorizationPending, time.Now().UTC()).
		Updates(map[string]any{
			"status":       status,
			"session_data": sessionData,
		})
	if updated.Error != nil {
		return updated.Error
	}
	if updated.RowsAffected != 1 {
		return fosite.ErrInvalidGrant
	}
	return nil
}

func (r deviceAuthorizationRecord) toDeviceAuthorization() (*DeviceAuthorization, error) {
	var scopes []string
	if err := json.Unmarshal(r.Scopes, &scopes); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device authorization scopes: %w", err)
	}
	var audience []string
	if err := json.Unmarshal(r.Audience, &audience); err != nil {
		return nil, fmt.Errorf("failed to unmarshal device authorization audience: %w", err)
	}
	return &DeviceAuthorization{
		CodeHash:     r.CodeHash,
		UserCode:     r.UserCode,
		RequestID:    r.RequestID,
		ClientID:     r.ClientID,
		Scopes:       scopes,
		Audience:     audience,
		Status:       DeviceAuthorizationStatus(r.Status),
		SessionData:  r.SessionData,
		CreatedAt:    r.CreatedAt,
		ExpiresAt:    r.ExpiresAt,
		LastPolledAt: r.LastPolledAt,
		PollInterval: r.PollInterval,
	}, nil
}

func deviceAuthorizationStorageError(err error) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return fosite.ErrNotFound
	}
	return fmt.Errorf("failed to load device authorization: %w", err)
}

func (r *sqlRepository) Close() error {
	sqlDB, err := r.db.DB()
	if err != nil {
		return fmt.Errorf("failed to get sql db: %w", err)
	}
	return sqlDB.Close()
}

func marshalRequest(req fosite.Requester) ([]byte, error) {
	data, err := json.Marshal(models.FromFositeReq(req))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	return data, nil
}

func unmarshalRequest(data []byte, sess fosite.Session) (fosite.Requester, error) {
	var req models.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("failed to unmarshal request: %w", err)
	}
	fositeReq := req.ToFositeReq()
	if err := restoreSession(fositeReq, req.SessionData, sess); err != nil {
		return nil, err
	}
	return fositeReq, nil
}

func marshalClient(client fosite.Client) ([]byte, error) {
	data, err := json.Marshal(models.FromFositeClient(client))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client: %w", err)
	}
	return data, nil
}

func unmarshalClient(data []byte) (fosite.Client, error) {
	var client models.Client
	if err := json.Unmarshal(data, &client); err != nil {
		return nil, fmt.Errorf("failed to unmarshal client: %w", err)
	}
	return client.ToFositeClient(), nil
}

func marshalAuthorizeRequest(req fosite.AuthorizeRequester) ([]byte, error) {
	data, err := json.Marshal(models.FromFositeAuthorizeRequest(req))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal authorize request: %w", err)
	}
	return data, nil
}

func unmarshalAuthorizeRequest(data []byte) (fosite.AuthorizeRequester, error) {
	var req models.AuthorizeRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("failed to unmarshal authorize request: %w", err)
	}
	return req.ToFositeAuthorizeRequest(), nil
}
