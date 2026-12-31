package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func registerAdminAndMemberForPwdTest(t *testing.T, e *testEnv) (adminCookie *http.Cookie, memberID int64, memberCookie *http.Cookie) {
	t.Helper()

	rrAdmin := e.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "admin_pwd",
		"password": "AdminOldPass!123",
	}, nil, true)
	if rrAdmin.Code != http.StatusCreated {
		t.Fatalf("初始化管理员失败: status=%d body=%s", rrAdmin.Code, rrAdmin.Body.String())
	}
	adminCookie = findSessionCookie(t, rrAdmin)

	rrInvite := e.doJSON(t, http.MethodPost, "/api/admin/invites", map[string]any{
		"note":                     "改密测试邀请码",
		"max_uses":                 2,
		"max_concurrent_sandboxes": 3,
		"expires_in_hours":         24,
	}, adminCookie, true)
	if rrInvite.Code != http.StatusCreated {
		t.Fatalf("创建激活码失败: status=%d body=%s", rrInvite.Code, rrInvite.Body.String())
	}
	var invResp struct {
		Invite struct {
			Code string `json:"code"`
		} `json:"invite"`
	}
	if err := json.Unmarshal(rrInvite.Body.Bytes(), &invResp); err != nil {
		t.Fatalf("解析激活码失败: %v", err)
	}

	rrMember := e.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "alice_pwd",
		"password":    "AliceInit!123",
		"invite_code": invResp.Invite.Code,
	}, nil, true)
	if rrMember.Code != http.StatusCreated {
		t.Fatalf("注册成员失败: status=%d body=%s", rrMember.Code, rrMember.Body.String())
	}
	var regResp struct {
		User struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rrMember.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("解析成员信息失败: %v", err)
	}
	return adminCookie, regResp.User.ID, findSessionCookie(t, rrMember)
}

func TestChangePasswordFlowAndSessionRotation(t *testing.T) {
	e := newTestEnv(t)
	_, _, deviceACookie := registerAdminAndMemberForPwdTest(t, e)

	// 模拟同一账号在另一台设备上也登录了一个独立会话
	rrLoginB := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	if rrLoginB.Code != http.StatusOK {
		t.Fatalf("设备 B 登录失败: status=%d body=%s", rrLoginB.Code, rrLoginB.Body.String())
	}
	deviceBCookie := findSessionCookie(t, rrLoginB)

	// 1. 缺少 CSRF 头应返回 403
	rrNoCSRF := e.doJSON(t, http.MethodPost, "/api/auth/password", map[string]string{
		"current_password": "AliceInit!123",
		"new_password":     "AliceNext!456",
	}, deviceACookie, false)
	if rrNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("期望无 CSRF 请求返回 403，实际: %d", rrNoCSRF.Code)
	}

	// 2. 未携带登录态应返回 401
	rrNoAuth := e.doJSON(t, http.MethodPost, "/api/auth/password", map[string]string{
		"current_password": "AliceInit!123",
		"new_password":     "AliceNext!456",
	}, nil, true)
	if rrNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("期望未登录改密返回 401，实际: %d", rrNoAuth.Code)
	}

	// 3. 当前密码错误、过短、超长、新旧密码相同均应返回 400
	badCases := []struct {
		name    string
		current string
		next    string
	}{
		{name: "empty-current", current: "", next: "AliceNext!456"},
		{name: "wrong-current", current: "WrongPass!999", next: "AliceNext!456"},
		{name: "too-short", current: "AliceInit!123", next: "short77"},
		{name: "too-long", current: "AliceInit!123", next: strings.Repeat("a", 73)},
		{name: "same-as-current", current: "AliceInit!123", next: "AliceInit!123"},
	}
	for _, tc := range badCases {
		rr := e.doJSON(t, http.MethodPost, "/api/auth/password", map[string]string{
			"current_password": tc.current,
			"new_password":     tc.next,
		}, deviceACookie, true)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("用例 %s 期望返回 400，实际: status=%d body=%s", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 4. 合法修改密码：应返回 200 并为当前浏览器下发轮换后的新 Cookie
	rrOK := e.doJSON(t, http.MethodPost, "/api/auth/password", map[string]string{
		"current_password": "AliceInit!123",
		"new_password":     "AliceNext!456",
	}, deviceACookie, true)
	if rrOK.Code != http.StatusOK {
		t.Fatalf("合法修改密码失败: status=%d body=%s", rrOK.Code, rrOK.Body.String())
	}
	rotatedCookie := findSessionCookie(t, rrOK)
	if rotatedCookie.Value == "" || rotatedCookie.Value == deviceACookie.Value {
		t.Fatalf("期望改密后轮换全新 Session Cookie")
	}

	// 5. 旧的设备 A Cookie 与设备 B Cookie 必须全部立即失效，而轮换后的新 Cookie 保持有效
	if rr := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, deviceACookie, false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望改密前的旧 Cookie 失效返回 401，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, deviceBCookie, false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望其他设备上的旧会话立即失效返回 401，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, rotatedCookie, false); rr.Code != http.StatusOK {
		t.Fatalf("期望轮换后的新 Cookie 保持登录态返回 200，实际: %d", rr.Code)
	}

	// 6. 旧密码无法再登录，新密码可正常登录
	if rr := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望旧密码登录被拒绝返回 401，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceNext!456",
	}, nil, true); rr.Code != http.StatusOK {
		t.Fatalf("期望新密码登录成功返回 200，实际: status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestAdminResetUserPasswordFlow(t *testing.T) {
	e := newTestEnv(t)
	adminCookie, memberID, memberCookie := registerAdminAndMemberForPwdTest(t, e)

	// 1. 普通成员无权调用管理员重置密码接口
	rrForbidden := e.doJSON(t, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/password", memberID), map[string]string{
		"new_password": "HackedPass!123",
	}, memberCookie, true)
	if rrForbidden.Code != http.StatusForbidden {
		t.Fatalf("期望普通成员调用管理员重置接口返回 403，实际: %d", rrForbidden.Code)
	}

	// 2. 管理员不能通过免旧密码的后台接口重置自身密码（ID=1）
	rrSelf := e.doJSON(t, http.MethodPost, "/api/admin/users/1/password", map[string]string{
		"new_password": "AdminBypass!123",
	}, adminCookie, true)
	if rrSelf.Code != http.StatusBadRequest {
		t.Fatalf("期望管理员免旧密码重置自身被拦截返回 400，实际: status=%d body=%s", rrSelf.Code, rrSelf.Body.String())
	}

	// 3. 目标用户不存在返回 404，过短密码返回 400
	if rr := e.doJSON(t, http.MethodPost, "/api/admin/users/9999/password", map[string]string{
		"new_password": "ValidPassword!123",
	}, adminCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("期望重置不存在用户返回 404，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/password", memberID), map[string]string{
		"new_password": "1234567",
	}, adminCookie, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("期望过短重置密码返回 400，实际: %d", rr.Code)
	}

	// 4. 管理员成功重置成员密码，成员现有登录态立即失效，且可用新密码登录
	rrReset := e.doJSON(t, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/password", memberID), map[string]string{
		"new_password": "ResetByAdmin!789",
	}, adminCookie, true)
	if rrReset.Code != http.StatusOK {
		t.Fatalf("管理员重置成员密码失败: status=%d body=%s", rrReset.Code, rrReset.Body.String())
	}

	if rr := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, memberCookie, false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望被重置密码的成员旧会话立即失效返回 401，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望被重置前的旧密码无法登录，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "ResetByAdmin!789",
	}, nil, true); rr.Code != http.StatusOK {
		t.Fatalf("期望重置后的新密码可正常登录，实际: status=%d body=%s", rr.Code, rr.Body.String())
	}
}
