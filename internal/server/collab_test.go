package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

type collabTokenResp struct {
	Ticket    string    `json:"ticket"`
	ExpiresAt time.Time `json:"expiresAt"`
	CanEdit   bool      `json:"canEdit"`
	WSPath    string    `json:"wsPath"`
}

type presenceResp struct {
	EntryID string                  `json:"entryId"`
	Editors []collab.EditorPresence `json:"editors"`
}

type wsTextMsg struct {
	Type         string                  `json:"type"`
	RoomID       string                  `json:"roomId"`
	Self         collab.EditorPresence   `json:"self"`
	Editors      []collab.EditorPresence `json:"editors"`
	EntryVersion int                     `json:"entryVersion"`
	EntryETag    string                  `json:"entryEtag"`
	EntryStatus  string                  `json:"entryStatus"`
	Code         string                  `json:"code"`
	Message      string                  `json:"message"`
	EntryID      string                  `json:"entryId"`
	PostType     string                  `json:"postType"`
	Version      int                     `json:"version"`
	ETag         string                  `json:"etag"`
	Status       string                  `json:"status"`
	Actor        collab.EventActor       `json:"actor"`
}

func mintCollabToken(t *testing.T, url string, hdr map[string]string) collabTokenResp {
	t.Helper()
	resp, body := doAuthReq(t, http.MethodPost, url, nil, hdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("collab-token %s expected 201, got %d: %s", url, resp.StatusCode, body)
	}
	var out collabTokenResp
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("unmarshal collab-token: %v (%s)", err, body)
	}
	if !strings.HasPrefix(out.Ticket, collab.TicketPrefix) {
		t.Fatalf("expected ticket prefix %q, got %q", collab.TicketPrefix, out.Ticket)
	}
	return out
}

func dialWS(t *testing.T, wsURL string, hdr http.Header) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	return dialer.Dial(wsURL, hdr)
}

func mustDialWS(t *testing.T, wsURL string, hdr http.Header) *websocket.Conn {
	t.Helper()
	conn, resp, err := dialWS(t, wsURL, hdr)
	if err != nil {
		var body []byte
		status := 0
		if resp != nil {
			status = resp.StatusCode
			body, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		t.Fatalf("dial %s failed (status=%d, body=%s): %v", wsURL, status, string(body), err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readTextMsgUntil(t *testing.T, conn *websocket.Conn, match func(wsTextMsg) bool) wsTextMsg {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		mt, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("readTextMsgUntil failed: %v", err)
		}
		if mt != websocket.TextMessage {
			continue
		}
		var msg wsTextMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			t.Fatalf("unmarshal ws text msg: %v (%s)", err, string(data))
		}
		if match(msg) {
			return msg
		}
	}
}

func readBinaryMsgUntil(t *testing.T, conn *websocket.Conn, match func([]byte) bool) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		mt, data, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("readBinaryMsgUntil failed: %v", err)
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		if match(data) {
			return data
		}
	}
}

func inviteAndAcceptUser(t *testing.T, adminBase string, ownerHdr map[string]string, email, role, displayName string, allowedPostTypes []string) (core.AuthResult, map[string]string, []*http.Cookie) {
	t.Helper()
	payload := map[string]any{
		"email": email,
		"role":  role,
	}
	if len(allowedPostTypes) > 0 {
		payload["allowedPostTypes"] = allowedPostTypes
	}
	resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", payload, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite %s (%s) expected 201, got %d: %s", email, role, resp.StatusCode, body)
	}
	var inv core.CreateInvitationResult
	if err := json.Unmarshal(body, &inv); err != nil {
		t.Fatalf("unmarshal invite: %v", err)
	}
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       inv.InviteToken,
		"password":    "CollabPass#1234",
		"displayName": displayName,
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept invite %s expected 201, got %d: %s", email, resp.StatusCode, body)
	}
	var authRes core.AuthResult
	if err := json.Unmarshal(body, &authRes); err != nil {
		t.Fatalf("unmarshal authRes: %v", err)
	}
	return authRes, map[string]string{"Authorization": "Bearer " + authRes.AccessToken}, resp.Cookies()
}

func TestCollabRealTimePresenceYjsRBACSecurityAgentBroadcastAndSingleton(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.AccessTokenTTL = 1 * time.Hour
		cfg.SecretKey = "collab-test-hmac-secret-0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	adminBase := "http://" + srv.Addr("admin")
	adminWSBase := "ws://" + srv.Addr("admin")
	agentBase := "http://" + srv.Addr("agent")

	now := time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// Bootstrap owner
	resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "OwnerSecret#1234",
		"displayName": "Alice Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	if err := json.Unmarshal(body, &ownerAuth); err != nil {
		t.Fatalf("unmarshal ownerAuth: %v", err)
	}
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}
	ownerCookies := resp.Cookies()

	// Create editor, viewer, writer, and restricted-post-type user
	editorAuth, editorHdr, _ := inviteAndAcceptUser(t, adminBase, ownerHdr, "editor@overtcms.test", auth.RoleEditor, "Bob Editor", nil)
	viewerAuth, viewerHdr, _ := inviteAndAcceptUser(t, adminBase, ownerHdr, "viewer@overtcms.test", auth.RoleViewer, "Charlie Viewer", nil)
	_, writerHdr, _ := inviteAndAcceptUser(t, adminBase, ownerHdr, "writer@overtcms.test", auth.RoleWriter, "Dana Writer", nil)
	_, restrictedHdr, restrictedCookies := inviteAndAcceptUser(t, adminBase, ownerHdr, "restricted@overtcms.test", auth.RoleEditor, "Eve Restricted", []string{"pages"})

	// Create post types: collection "articles", collection "pages", singleton "site_settings"
	for _, pt := range []map[string]any{
		{
			"slug": "articles", "singularName": "Article", "pluralName": "Articles",
			"fields": []map[string]any{
				{"key": "title", "type": "string", "label": "Title", "required": true},
				{"key": "body", "type": "text", "label": "Body"},
			},
		},
		{
			"slug": "pages", "singularName": "Page", "pluralName": "Pages",
			"fields": []map[string]any{
				{"key": "title", "type": "string", "label": "Title", "required": true},
			},
		},
		{
			"slug": "site_settings", "kind": "singleton", "singularName": "Site Settings", "pluralName": "Site Settings",
			"fields": []map[string]any{
				{"key": "siteTitle", "type": "string", "label": "Site Title", "required": true},
			},
		},
	} {
		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", pt, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %v expected 201, got %d: %s", pt["slug"], resp.StatusCode, body)
		}
	}

	// Create two articles (entry1 by Owner, entry2 by Writer)
	createArticle := func(slug, title string, hdr map[string]string) domain.Entry {
		t.Helper()
		r, b := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/articles/entries", map[string]any{
			"slug": slug,
			"data": map[string]any{"title": title, "body": "Initial body"},
		}, hdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create article %s expected 201, got %d: %s", slug, r.StatusCode, b)
		}
		var res struct {
			Entry domain.Entry `json:"entry"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			t.Fatalf("unmarshal entry: %v", err)
		}
		return res.Entry
	}

	entry1 := createArticle("collab-post-1", "Collab Post 1", ownerHdr)
	entry2 := createArticle("collab-post-2", "Collab Post 2", writerHdr)

	// Verify writer ownership canEdit calculation on collab-token
	writerOnOthers := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), writerHdr)
	if writerOnOthers.CanEdit {
		t.Fatalf("expected writer to have canEdit=false on entry created by owner")
	}
	writerOnOwn := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry2.ID), writerHdr)
	if !writerOnOwn.CanEdit {
		t.Fatalf("expected writer to have canEdit=true on entry they created")
	}

	// =========================================================================
	// 1. Two editors join same entry via single-use collab-token, exchange Yjs & awareness
	// =========================================================================
	ownerTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), ownerHdr)
	editorTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), editorHdr)
	if !ownerTok.CanEdit || !editorTok.CanEdit {
		t.Fatalf("expected both owner and editor canEdit=true")
	}

	wsOrigin := http.Header{"Origin": []string{adminBase}}
	ownerConn := mustDialWS(t, adminWSBase+ownerTok.WSPath+"?ticket="+ownerTok.Ticket, wsOrigin)

	welcome1 := readTextMsgUntil(t, ownerConn, func(m wsTextMsg) bool { return m.Type == "welcome" })
	if welcome1.Self.UserID != ownerAuth.User.ID || !welcome1.Self.CanEdit || welcome1.EntryVersion != entry1.Version || welcome1.EntryStatus != "draft" {
		t.Fatalf("unexpected welcome1: %+v", welcome1)
	}
	if welcome1.Self.Color == "" || len(welcome1.Editors) != 1 {
		t.Fatalf("expected color and 1 editor in welcome1: %+v", welcome1)
	}

	// Editor joins same room
	editorConn := mustDialWS(t, adminWSBase+editorTok.WSPath+"?ticket="+editorTok.Ticket, wsOrigin)
	welcome2 := readTextMsgUntil(t, editorConn, func(m wsTextMsg) bool { return m.Type == "welcome" })
	if welcome2.Self.UserID != editorAuth.User.ID || len(welcome2.Editors) != 2 {
		t.Fatalf("expected 2 editors in welcome2, got %+v", welcome2)
	}
	presOnOwner := readTextMsgUntil(t, ownerConn, func(m wsTextMsg) bool {
		return m.Type == "presence.state" && len(m.Editors) == 2
	})
	if len(presOnOwner.Editors) != 2 {
		t.Fatalf("expected 2 editors on owner presence.state, got %+v", presOnOwner.Editors)
	}

	// Verify GET .../presence returns both editors
	resp, body = doAuthReq(t, http.MethodGet, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/presence", adminBase, entry1.ID), nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("presence expected 200, got %d: %s", resp.StatusCode, body)
	}
	var pres presenceResp
	if err := json.Unmarshal(body, &pres); err != nil {
		t.Fatalf("unmarshal presence: %v", err)
	}
	if pres.EntryID != entry1.ID || len(pres.Editors) != 2 {
		t.Fatalf("expected entryId=%s and 2 editors, got %+v", entry1.ID, pres)
	}

	// Exchange Yjs binary SyncUpdate from Owner -> Editor
	yjsUpdate := collab.WriteVarUint8Array(collab.WriteVarUint(collab.WriteVarUint(nil, collab.MessageSync), collab.SyncUpdate), []byte("yjs-delta-1"))
	if err := ownerConn.WriteMessage(websocket.BinaryMessage, yjsUpdate); err != nil {
		t.Fatalf("owner write yjsUpdate: %v", err)
	}
	gotUpdate := readBinaryMsgUntil(t, editorConn, func(b []byte) bool { return bytes.Equal(b, yjsUpdate) })
	if !bytes.Equal(gotUpdate, yjsUpdate) {
		t.Fatalf("editor did not receive exact yjsUpdate")
	}

	// Exchange Yjs Awareness frame from Editor -> Owner (clientID=777, clock=5)
	editorAwareness := collab.EncodeAwarenessFrame([]collab.AwarenessEntry{
		{ClientID: 777, Clock: 5, StateJSON: `{"user":{"name":"Bob Editor","color":"#DC2626"}}`},
	})
	if err := editorConn.WriteMessage(websocket.BinaryMessage, editorAwareness); err != nil {
		t.Fatalf("editor write awareness: %v", err)
	}
	gotAw := readBinaryMsgUntil(t, ownerConn, func(b []byte) bool { return bytes.Equal(b, editorAwareness) })
	if !bytes.Equal(gotAw, editorAwareness) {
		t.Fatalf("owner did not receive exact editor awareness")
	}

	// ActiveField update via JSON control frame
	if err := editorConn.WriteJSON(map[string]any{"type": "presence.update", "activeField": "body"}); err != nil {
		t.Fatalf("editor presence.update: %v", err)
	}
	updatedPres := readTextMsgUntil(t, ownerConn, func(m wsTextMsg) bool {
		if m.Type != "presence.state" {
			return false
		}
		for _, ed := range m.Editors {
			if ed.UserID == editorAuth.User.ID && ed.ActiveField == "body" {
				return true
			}
		}
		return false
	})
	if len(updatedPres.Editors) != 2 {
		t.Fatalf("unexpected editors after presence.update: %+v", updatedPres.Editors)
	}

	// JSON ping -> pong
	if err := ownerConn.WriteJSON(map[string]any{"type": "ping"}); err != nil {
		t.Fatalf("owner ping: %v", err)
	}
	_ = readTextMsgUntil(t, ownerConn, func(m wsTextMsg) bool { return m.Type == "pong" })

	// =========================================================================
	// 2. Disconnect broadcasts updated presence.state AND Yjs awareness removal (no ghost cursor!)
	// =========================================================================
	_ = editorConn.Close()

	// Owner MUST receive synthesized Yjs awareness removal frame (clientID=777, clock=6, stateJSON="null")
	removalBin := readBinaryMsgUntil(t, ownerConn, func(b []byte) bool {
		entries, err := collab.ParseAwarenessFrame(b)
		return err == nil && len(entries) == 1 && entries[0].ClientID == 777 && entries[0].Clock == 6 && entries[0].IsRemoval && entries[0].StateJSON == "null"
	})
	if len(removalBin) == 0 {
		t.Fatalf("expected non-empty awareness removal frame")
	}
	// Owner MUST also receive presence.state with only 1 editor
	afterLeave := readTextMsgUntil(t, ownerConn, func(m wsTextMsg) bool {
		return m.Type == "presence.state" && len(m.Editors) == 1
	})
	if afterLeave.Editors[0].UserID != ownerAuth.User.ID {
		t.Fatalf("expected only owner remaining, got %+v", afterLeave.Editors)
	}

	// =========================================================================
	// 3. Multi-tab same user: closing 1 of 2 tabs keeps user (tabs: 1); closing 2nd removes them
	// =========================================================================
	ownerTokTab2 := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), ownerHdr)
	ownerTab2 := mustDialWS(t, adminWSBase+ownerTokTab2.WSPath+"?ticket="+ownerTokTab2.Ticket, wsOrigin)

	// Tab 2 should also receive the buffered yjsUpdate automatically on join!
	_ = readTextMsgUntil(t, ownerTab2, func(m wsTextMsg) bool {
		return m.Type == "welcome" && m.Self.Tabs == 2 && len(m.Editors) == 1
	})
	replayedUpd := readBinaryMsgUntil(t, ownerTab2, func(b []byte) bool { return bytes.Equal(b, yjsUpdate) })
	if !bytes.Equal(replayedUpd, yjsUpdate) {
		t.Fatalf("expected buffered yjsUpdate replayed to newly joined tab")
	}

	// Close Tab 1 -> Tab 2 stays present with tabs=1
	_ = ownerConn.Close()
	afterTab1Close := readTextMsgUntil(t, ownerTab2, func(m wsTextMsg) bool {
		return m.Type == "presence.state" && len(m.Editors) == 1 && m.Editors[0].Tabs == 1
	})
	if afterTab1Close.Editors[0].UserID != ownerAuth.User.ID || afterTab1Close.Editors[0].Tabs != 1 {
		t.Fatalf("expected owner with tabs=1 after tab1 close, got %+v", afterTab1Close.Editors)
	}

	// =========================================================================
	// 4. Viewer RBAC enforcement: receives live updates, SyncStep1 allowed, Update/SyncStep2 REJECTED
	// =========================================================================
	viewerTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), viewerHdr)
	if viewerTok.CanEdit {
		t.Fatalf("expected viewer collab-token canEdit=false")
	}
	viewerConn := mustDialWS(t, adminWSBase+viewerTok.WSPath+"?ticket="+viewerTok.Ticket, wsOrigin)
	viewerWelcome := readTextMsgUntil(t, viewerConn, func(m wsTextMsg) bool { return m.Type == "welcome" })
	if viewerWelcome.Self.UserID != viewerAuth.User.ID || viewerWelcome.Self.CanEdit {
		t.Fatalf("expected viewer welcome canEdit=false, got %+v", viewerWelcome)
	}

	// Viewer sends SyncStep1 -> allowed and relayed to ownerTab2
	syncStep1 := collab.WriteVarUint8Array(collab.WriteVarUint(collab.WriteVarUint(nil, collab.MessageSync), collab.SyncStep1), []byte{0x00})
	if err := viewerConn.WriteMessage(websocket.BinaryMessage, syncStep1); err != nil {
		t.Fatalf("viewer write SyncStep1: %v", err)
	}
	_ = readBinaryMsgUntil(t, ownerTab2, func(b []byte) bool { return bytes.Equal(b, syncStep1) })

	// Owner sends Yjs SyncUpdate -> Viewer receives it live
	yjsUpdate2 := collab.WriteVarUint8Array(collab.WriteVarUint(collab.WriteVarUint(nil, collab.MessageSync), collab.SyncUpdate), []byte("owner-live-edit"))
	if err := ownerTab2.WriteMessage(websocket.BinaryMessage, yjsUpdate2); err != nil {
		t.Fatalf("owner write yjsUpdate2: %v", err)
	}
	_ = readBinaryMsgUntil(t, viewerConn, func(b []byte) bool { return bytes.Equal(b, yjsUpdate2) })

	// Viewer sends Yjs SyncUpdate -> MUST be rejected with JSON read_only error and NEVER relayed to ownerTab2!
	viewerForbiddenUpdate := collab.WriteVarUint8Array(collab.WriteVarUint(collab.WriteVarUint(nil, collab.MessageSync), collab.SyncUpdate), []byte("illegal-viewer-edit"))
	if err := viewerConn.WriteMessage(websocket.BinaryMessage, viewerForbiddenUpdate); err != nil {
		t.Fatalf("viewer write forbidden update: %v", err)
	}
	readOnlyErr := readTextMsgUntil(t, viewerConn, func(m wsTextMsg) bool {
		return m.Type == "error" && m.Code == "read_only"
	})
	if readOnlyErr.Message == "" {
		t.Fatalf("expected descriptive read_only message")
	}

	// Viewer sends Yjs SyncStep2 -> ALSO rejected with read_only!
	viewerForbiddenStep2 := collab.WriteVarUint8Array(collab.WriteVarUint(collab.WriteVarUint(nil, collab.MessageSync), collab.SyncStep2), []byte("illegal-step2"))
	if err := viewerConn.WriteMessage(websocket.BinaryMessage, viewerForbiddenStep2); err != nil {
		t.Fatalf("viewer write forbidden SyncStep2: %v", err)
	}
	_ = readTextMsgUntil(t, viewerConn, func(m wsTextMsg) bool {
		return m.Type == "error" && m.Code == "read_only"
	})

	// Confirm ownerTab2 NEVER received viewer's forbidden binary updates by sending a ping sentinel after them
	if err := ownerTab2.WriteJSON(map[string]any{"type": "ping"}); err != nil {
		t.Fatalf("ownerTab2 sentinel ping: %v", err)
	}
	for {
		_ = ownerTab2.SetReadDeadline(time.Now().Add(2 * time.Second))
		mt, data, err := ownerTab2.ReadMessage()
		if err != nil {
			t.Fatalf("ownerTab2 sentinel read failed: %v", err)
		}
		if mt == websocket.BinaryMessage {
			if bytes.Equal(data, viewerForbiddenUpdate) || bytes.Equal(data, viewerForbiddenStep2) {
				t.Fatalf("SECURITY VIOLATION: viewer write frame was relayed to editor!")
			}
			continue
		}
		var m wsTextMsg
		_ = json.Unmarshal(data, &m)
		if m.Type == "pong" {
			break
		}
	}

	// =========================================================================
	// 5. Security checks: unauthed 401, reused ticket 401, wrong-entry 403, cross-origin 403, restricted post-type 403
	// =========================================================================
	entry1WSURL := fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab", adminWSBase, entry1.ID)

	// 5a. Unauthenticated WS -> 401 JSON
	_, badResp, err := dialWS(t, entry1WSURL, nil)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated WS expected 401, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 5b. Reused single-use ticket -> 401
	_, badResp, err = dialWS(t, entry1WSURL+"?ticket="+ownerTok.Ticket, wsOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused ticket expected 401, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 5c. Wrong-entry ticket -> 403
	wrongEntryTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry2.ID), ownerHdr)
	_, badResp, err = dialWS(t, entry1WSURL+"?ticket="+wrongEntryTok.Ticket, wsOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong-entry ticket expected 403, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 5d. Cross-origin WS -> 403
	freshTok := mintCollabToken(t, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), ownerHdr)
	_, badResp, err = dialWS(t, entry1WSURL+"?ticket="+freshTok.Ticket, http.Header{"Origin": []string{"https://evil.attacker.example"}})
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WS expected 403, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 5e. Restricted post-type user -> 403 on collab-token, presence, and cookie WS
	resp, body = doAuthReq(t, http.MethodPost, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/collab-token", adminBase, entry1.ID), nil, restrictedHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)
	resp, body = doAuthReq(t, http.MethodGet, fmt.Sprintf("%s/admin-api/v1/sites/default/collections/articles/entries/%s/presence", adminBase, entry1.ID), nil, restrictedHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	restrictedCookieHdr := http.Header{"Origin": []string{adminBase}}
	for _, c := range restrictedCookies {
		restrictedCookieHdr.Add("Cookie", c.Name+"="+c.Value)
	}
	_, badResp, err = dialWS(t, entry1WSURL, restrictedCookieHdr)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("restricted post-type cookie WS expected 403, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()

	// 5f. Cookie-authenticated WS requires Origin header (missing Origin -> 403; valid Origin -> 101)
	ownerCookieNoOrigin := http.Header{}
	ownerCookieWithOrigin := http.Header{"Origin": []string{adminBase}}
	for _, c := range ownerCookies {
		ownerCookieNoOrigin.Add("Cookie", c.Name+"="+c.Value)
		ownerCookieWithOrigin.Add("Cookie", c.Name+"="+c.Value)
	}
	_, badResp, err = dialWS(t, entry1WSURL, ownerCookieNoOrigin)
	if err == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie WS without Origin expected 403, got err=%v resp=%v", err, badResp)
	}
	_ = badResp.Body.Close()
	cookieConn := mustDialWS(t, entry1WSURL, ownerCookieWithOrigin)
	_ = readTextMsgUntil(t, cookieConn, func(m wsTextMsg) bool { return m.Type == "welcome" && m.Self.UserID == ownerAuth.User.ID })
	_ = cookieConn.Close()

	// =========================================================================
	// 6. AI Agent Plane live entry.saved broadcast to connected Admin WS editor
	// =========================================================================
	agentKeyRes, err := engine.CreateAPIKey(context.Background(), "default", domain.Actor{
		Kind: domain.ActorKindUser,
		ID:   ownerAuth.User.ID,
		Name: ownerAuth.User.DisplayName,
	}, core.CreateAPIKeyInput{
		Name:   "Editorial AI Agent",
		Preset: auth.PresetAgentPublisher,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey failed: %v", err)
	}
	agentHdr := map[string]string{"Authorization": "Bearer " + agentKeyRes.PlaintextKey}

	// Agent PATCHes entry1
	resp, body = doAuthReq(t, http.MethodPatch, fmt.Sprintf("%s/agent/v1/collections/articles/entries/%s", agentBase, entry1.ID), map[string]any{
		"expectedVersion": entry1.Version,
		"data":            map[string]any{"body": "Updated by AI Agent"},
	}, agentHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent patch expected 200, got %d: %s", resp.StatusCode, body)
	}
	savedDraftEvt := readTextMsgUntil(t, ownerTab2, func(m wsTextMsg) bool {
		return m.Type == "entry.saved" && m.Version == 2
	})
	if savedDraftEvt.EntryID != entry1.ID || savedDraftEvt.PostType != "articles" || savedDraftEvt.Status != "draft" || savedDraftEvt.Actor.Kind != string(domain.ActorKindAPIKey) {
		t.Fatalf("unexpected agent patch entry.saved event: %+v", savedDraftEvt)
	}

	// Agent Publishes entry1
	resp, body = doAuthReq(t, http.MethodPost, fmt.Sprintf("%s/agent/v1/collections/articles/entries/%s/publish", agentBase, entry1.ID), map[string]any{
		"expectedVersion": 2,
	}, agentHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent publish expected 200, got %d: %s", resp.StatusCode, body)
	}
	savedPubEvt := readTextMsgUntil(t, ownerTab2, func(m wsTextMsg) bool {
		return m.Type == "entry.saved" && m.Version == 3 && m.Status == "published"
	})
	if savedPubEvt.EntryID != entry1.ID || savedPubEvt.ETag == "" || savedPubEvt.Actor.Name != "Editorial AI Agent" {
		t.Fatalf("unexpected agent publish entry.saved event: %+v", savedPubEvt)
	}

	// Close remaining peers on entry1 and verify room eviction
	_ = ownerTab2.Close()
	_ = viewerConn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(engine.ListEntryPresence(entry1.SiteID, entry1.ID)) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := engine.ListEntryPresence(entry1.SiteID, entry1.ID); len(got) != 0 {
		t.Fatalf("expected 0 editors after all peers closed, got %+v", got)
	}

	// =========================================================================
	// 7. Singleton collaboration end-to-end
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/singletons/site_settings", map[string]any{
		"data": map[string]any{"siteTitle": "Overt News"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("init singleton expected 200, got %d: %s", resp.StatusCode, body)
	}

	ownerSingletonTok := mintCollabToken(t, adminBase+"/admin-api/v1/sites/default/singletons/site_settings/collab-token", ownerHdr)
	if !ownerSingletonTok.CanEdit {
		t.Fatalf("expected owner canEdit=true on singleton")
	}
	// Writer lacks CapEntryEditAll -> canEdit MUST be false on singletons!
	writerSingletonTok := mintCollabToken(t, adminBase+"/admin-api/v1/sites/default/singletons/site_settings/collab-token", writerHdr)
	if writerSingletonTok.CanEdit {
		t.Fatalf("expected writer canEdit=false on singleton")
	}

	sOwnerConn := mustDialWS(t, adminWSBase+ownerSingletonTok.WSPath+"?ticket="+ownerSingletonTok.Ticket, wsOrigin)
	sWriterConn := mustDialWS(t, adminWSBase+writerSingletonTok.WSPath+"?ticket="+writerSingletonTok.Ticket, wsOrigin)

	_ = readTextMsgUntil(t, sOwnerConn, func(m wsTextMsg) bool { return m.Type == "presence.state" && len(m.Editors) == 2 })
	_ = readTextMsgUntil(t, sWriterConn, func(m wsTextMsg) bool { return m.Type == "welcome" && !m.Self.CanEdit })

	// Verify GET .../singletons/site_settings/presence
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/singletons/site_settings/presence", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("singleton presence expected 200, got %d: %s", resp.StatusCode, body)
	}
	var sPres presenceResp
	if err := json.Unmarshal(body, &sPres); err != nil {
		t.Fatalf("unmarshal singleton presence: %v", err)
	}
	if len(sPres.Editors) != 2 {
		t.Fatalf("expected 2 editors on singleton presence, got %+v", sPres)
	}

	// Writer cannot push Yjs updates on singleton
	if err := sWriterConn.WriteMessage(websocket.BinaryMessage, viewerForbiddenUpdate); err != nil {
		t.Fatalf("writer singleton update: %v", err)
	}
	_ = readTextMsgUntil(t, sWriterConn, func(m wsTextMsg) bool { return m.Type == "error" && m.Code == "read_only" })

	// Updating singleton broadcasts entry.saved to connected singleton peers
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/singletons/site_settings", map[string]any{
		"expectedVersion": 1,
		"data":            map[string]any{"siteTitle": "Overt News Live"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update singleton expected 200, got %d: %s", resp.StatusCode, body)
	}
	sSaved := readTextMsgUntil(t, sOwnerConn, func(m wsTextMsg) bool { return m.Type == "entry.saved" && m.Version == 2 })
	if sSaved.PostType != "site_settings" || sSaved.Version != 2 {
		t.Fatalf("unexpected singleton entry.saved event: %+v", sSaved)
	}
}
