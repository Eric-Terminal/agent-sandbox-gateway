package authn

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	defaultTicketTTL  = 5 * time.Minute
	maxActiveTickets  = 4096
	max2FAVerifyTries = 5
)

var (
	ErrTicketExpiredOrInvalid = errors.New("安全验证会话已过期或无效，请重新操作")
	ErrTooManyVerifyAttempts  = errors.New("验证码连续错误次数过多，请重新登录")
)

// WebAuthnCeremony 表示一次待浏览器完成的 WebAuthn 注册或签名挑战上下文。
type WebAuthnCeremony struct {
	Kind           string // register | login_passwordless | login_2fa
	UserID         int64
	Pending2FAID   string
	Challenge      []byte
	RPID           string
	ExpectedOrigin string
	ExpiresAt      time.Time
}

// Pending2FASession 表示用户名与密码已核验通过、等待完成第二步 2FA（TOTP / Passkey / 恢复码）的短效会话。
type Pending2FASession struct {
	UserID    int64
	Failures  int
	ExpiresAt time.Time
}

// ChallengeStore 在内存中安全托管短效一次性 WebAuthn 挑战与两步验证中间票据。
type ChallengeStore struct {
	ttl      time.Duration
	now      func() time.Time
	mu       sync.Mutex
	webauthn map[string]*WebAuthnCeremony
	twoFA    map[string]*Pending2FASession
}

// NewChallengeStore 创建短效挑战与两步验证票据管理器。
func NewChallengeStore(ttl time.Duration) *ChallengeStore {
	if ttl <= 0 {
		ttl = defaultTicketTTL
	}
	return &ChallengeStore{
		ttl:      ttl,
		now:      func() time.Time { return time.Now().UTC() },
		webauthn: make(map[string]*WebAuthnCeremony),
		twoFA:    make(map[string]*Pending2FASession),
	}
}

// IssueWebAuthnCeremony 签发一次性 32 字节随机挑战并返回 ceremonyID 与挑战字节。
func (s *ChallengeStore) IssueWebAuthnCeremony(kind string, userID int64, pending2FAID, rpID, expectedOrigin string) (string, []byte, error) {
	id, err := randomTokenHex(24)
	if err != nil {
		return "", nil, err
	}
	chal := make([]byte, 32)
	if _, err := rand.Read(chal); err != nil {
		return "", nil, err
	}

	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)
	s.webauthn[id] = &WebAuthnCeremony{
		Kind:           kind,
		UserID:         userID,
		Pending2FAID:   pending2FAID,
		Challenge:      chal,
		RPID:           rpID,
		ExpectedOrigin: expectedOrigin,
		ExpiresAt:      now.Add(s.ttl),
	}
	return id, append([]byte(nil), chal...), nil
}

// ConsumeWebAuthnCeremony 原子取出并立即销毁指定类型的 WebAuthn 挑战，彻底杜绝签名重放。
func (s *ChallengeStore) ConsumeWebAuthnCeremony(ceremonyID, expectedKind string) (*WebAuthnCeremony, error) {
	if ceremonyID == "" {
		return nil, ErrTicketExpiredOrInvalid
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.webauthn[ceremonyID]
	delete(s.webauthn, ceremonyID)
	if !ok || entry.Kind != expectedKind || !now.Before(entry.ExpiresAt) {
		return nil, ErrTicketExpiredOrInvalid
	}
	return entry, nil
}

// IssuePending2FA 在第一因素（密码）通过后签发短效待验证票据。
func (s *ChallengeStore) IssuePending2FA(userID int64) (string, error) {
	token, err := randomTokenHex(24)
	if err != nil {
		return "", err
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(now)
	s.twoFA[token] = &Pending2FASession{
		UserID:    userID,
		Failures:  0,
		ExpiresAt: now.Add(s.ttl),
	}
	return token, nil
}

// PeekPending2FA 读取尚未过期的两步验证票据所属用户（供发起 Passkey 2FA 挑战时关联用户）。
func (s *ChallengeStore) PeekPending2FA(token string) (int64, error) {
	if token == "" {
		return 0, ErrTicketExpiredOrInvalid
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.twoFA[token]
	if !ok || !now.Before(sess.ExpiresAt) {
		delete(s.twoFA, token)
		return 0, ErrTicketExpiredOrInvalid
	}
	return sess.UserID, nil
}

// Record2FAFailure 在第二因素校验失败时递增失败计数；达到阈值（5 次）后立即销毁票据防暴力猜解 6 位验证码。
func (s *ChallengeStore) Record2FAFailure(token string) error {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.twoFA[token]
	if !ok || !now.Before(sess.ExpiresAt) {
		delete(s.twoFA, token)
		return ErrTicketExpiredOrInvalid
	}
	sess.Failures++
	if sess.Failures >= max2FAVerifyTries {
		delete(s.twoFA, token)
		return ErrTooManyVerifyAttempts
	}
	return nil
}

// ConsumePending2FA 在第二因素核验通过后原子销毁两步验证票据并返回用户 ID。
func (s *ChallengeStore) ConsumePending2FA(token string) (int64, error) {
	if token == "" {
		return 0, ErrTicketExpiredOrInvalid
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.twoFA[token]
	delete(s.twoFA, token)
	if !ok || !now.Before(sess.ExpiresAt) {
		return 0, ErrTicketExpiredOrInvalid
	}
	return sess.UserID, nil
}

func (s *ChallengeStore) pruneLocked(now time.Time) {
	if len(s.webauthn) >= maxActiveTickets {
		for k, v := range s.webauthn {
			if !now.Before(v.ExpiresAt) {
				delete(s.webauthn, k)
			}
		}
		if len(s.webauthn) >= maxActiveTickets {
			for k := range s.webauthn {
				delete(s.webauthn, k)
				break
			}
		}
	}
	if len(s.twoFA) >= maxActiveTickets {
		for k, v := range s.twoFA {
			if !now.Before(v.ExpiresAt) {
				delete(s.twoFA, k)
			}
		}
		if len(s.twoFA) >= maxActiveTickets {
			for k := range s.twoFA {
				delete(s.twoFA, k)
				break
			}
		}
	}
}

func randomTokenHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
