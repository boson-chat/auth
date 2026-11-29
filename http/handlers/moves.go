package handlers

import (
	"encoding/json"
	nethttp "net/http"
	"strings"
	"time"

	"github.com/boson-chat/auth/internal/db/repositories/accountmove"
	"github.com/boson-chat/auth/internal/services/federation"
)

// Account moves (docs/federation.md#account-moves).
const (
	moveRequestsPath = "/v1/federation/move-requests"
	movesPath        = "/v1/federation/moves"
	meMovePath       = "/v1/me/move"
	// Bodies: the bundle content (≤ 256 KB) as JSON, or a bundle (≤ 512 KB).
	maxMoveBody   = federation.MaxMoveDataBytes + 64<<10
	maxBundleBody = federation.MaxBundleBytes + 4<<10
)

// movePaths are called from apps on any origin (bearer tokens) and by
// other servers (the inbox): CORS * without credentials, like the rest of
// federation.
func movePaths(path string) bool {
	return path == moveRequestsPath || strings.HasPrefix(path, moveRequestsPath+"/") ||
		path == movesPath || strings.HasPrefix(path, movesPath+"/") || path == meMovePath
}

func (h *Handlers) registerMoves(mux *nethttp.ServeMux) {
	// New server.
	mux.HandleFunc("POST "+moveRequestsPath, h.authed(h.moveRequest))
	mux.HandleFunc("GET "+moveRequestsPath+"/{id}", h.authed(h.moveRequestGet))
	mux.HandleFunc("POST "+movesPath+"/inbox", h.moveInbox)
	mux.HandleFunc("POST "+movesPath+"/import", h.authed(h.moveImport))
	// Old server.
	mux.HandleFunc("POST "+movesPath, h.authed(h.moveOut))
	mux.HandleFunc("POST "+movesPath+"/export", h.authed(h.moveExport))
	mux.HandleFunc("GET "+meMovePath, h.authed(h.meMove))
	mux.HandleFunc("PATCH "+meMovePath, h.authed(h.meMoveUpdate))
	mux.HandleFunc("DELETE "+meMovePath, h.authed(h.meMoveUndo))
}

// moveJSON is the old server's record of an account that moved away.
type moveJSON struct {
	MovedTo     string     `json:"moved_to"`
	Domain      string     `json:"domain"`
	Issuer      string     `json:"issuer"`
	OldAccount  string     `json:"old_account"`
	MovedAt     time.Time  `json:"moved_at"`
	DeleteAfter *time.Time `json:"delete_after"`
}

func toMove(m *accountmove.Move) *moveJSON {
	if m == nil {
		return nil
	}
	return &moveJSON{MovedTo: m.MovedTo, Domain: m.TargetDomain, Issuer: m.TargetIssuer, OldAccount: m.OldAccount,
		MovedAt: m.MovedAt, DeleteAfter: m.DeleteAfter}
}

// moveImportJSON is a move into an account here.
type moveImportJSON struct {
	ID       string  `json:"id"`
	Kind     string  `json:"kind"`
	Status   string  `json:"status"` // pending | completed | expired
	From     string  `json:"from"`
	Identity *string `json:"identity"`
	// Data is the validated bundle content once completed.
	Data        json.RawMessage `json:"data"`
	CreatedAt   time.Time       `json:"created_at"`
	ExpiresAt   *time.Time      `json:"expires_at"`
	CompletedAt *time.Time      `json:"completed_at"`
}

func toMoveImport(i *accountmove.Import) moveImportJSON {
	out := moveImportJSON{ID: i.ID, Kind: i.Kind, Status: i.Status, From: i.SourceDomain, Identity: i.SourceIdentity,
		CreatedAt: i.CreatedAt, CompletedAt: i.CompletedAt}
	if i.Status != accountmove.StatusCompleted {
		exp := i.ExpiresAt
		out.ExpiresAt = &exp
	}
	if len(i.Data) > 0 {
		out.Data = json.RawMessage(i.Data)
	} else {
		out.Data = json.RawMessage("null")
	}
	return out
}

func (h *Handlers) moveLimit(w nethttp.ResponseWriter, r *nethttp.Request) bool {
	return h.Limits.allow(w, r, BucketFederationMove, "id:"+principalFrom(r).UserID)
}

type moveRequestReq struct {
	From string `json:"from"`
}

// moveRequest: POST /v1/federation/move-requests {from} → 201 {move, ticket, expires_in, audience, source}.
func (h *Handlers) moveRequest(w nethttp.ResponseWriter, r *nethttp.Request) {
	var req moveRequestReq
	if err := decode(w, r, &req); err != nil {
		writeError(w, r, err)
		return
	}
	if !h.moveLimit(w, r) {
		return
	}
	res, err := h.Federation.RequestMove(r.Context(), principalFrom(r), req.From)
	if err != nil {
		writeError(w, r, err)
		return
	}
	src := map[string]any{"domain": res.Source.Domain, "issuer": res.Source.Issuer}
	if m := res.Source.Moves; m != nil {
		src["move_endpoint"], src["export_endpoint"] = m.MoveEndpoint, m.ExportEndpoint
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusCreated, map[string]any{
		"move": toMoveImport(res.Import), "ticket": res.Ticket,
		"expires_in": int64(federation.MoveRequestTTL.Seconds()), "audience": h.Config.TokenConfig.Issuer, "source": src,
	})
}

// moveRequestGet: GET /v1/federation/move-requests/{id} → the import.
func (h *Handlers) moveRequestGet(w nethttp.ResponseWriter, r *nethttp.Request) {
	imp, err := h.Federation.MoveImport(r.Context(), principalFrom(r).UserID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusOK, toMoveImport(imp))
}

type bundleReq struct {
	Bundle string `json:"bundle"`
}

// moveInbox: POST /v1/federation/moves/inbox {bundle} (server to server)
// → {identity, move_id}.
func (h *Handlers) moveInbox(w nethttp.ResponseWriter, r *nethttp.Request) {
	if !h.Limits.allow(w, r, BucketFederationMoveInbox, "") {
		return
	}
	var req bundleReq
	if err := decodeLimit(w, r, &req, maxBundleBody); err != nil {
		writeError(w, r, err)
		return
	}
	identity, imp, err := h.Federation.ReceiveMove(r.Context(), req.Bundle)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusOK, map[string]any{"identity": identity, "move_id": imp.ID})
}

// moveImport: POST /v1/federation/moves/import {bundle} (an export file's) → the import.
func (h *Handlers) moveImport(w nethttp.ResponseWriter, r *nethttp.Request) {
	var req bundleReq
	if err := decodeLimit(w, r, &req, maxBundleBody); err != nil {
		writeError(w, r, err)
		return
	}
	if !h.moveLimit(w, r) {
		return
	}
	imp, err := h.Federation.ImportMoveFile(r.Context(), principalFrom(r), req.Bundle)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusOK, toMoveImport(imp))
}

// moveOut: POST /v1/federation/moves {to, ticket, old_account, data} → {moved}.
func (h *Handlers) moveOut(w nethttp.ResponseWriter, r *nethttp.Request) {
	var req federation.MoveOutInput
	if err := decodeLimit(w, r, &req, maxMoveBody); err != nil {
		writeError(w, r, err)
		return
	}
	if !h.moveLimit(w, r) {
		return
	}
	m, err := h.Federation.MoveOut(r.Context(), principalFrom(r), req)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusOK, map[string]any{"moved": toMove(m)})
}

type moveExportReq struct {
	To   string          `json:"to"`
	Data json.RawMessage `json:"data"`
}

// moveExport: POST /v1/federation/moves/export {to, data} → the export file.
func (h *Handlers) moveExport(w nethttp.ResponseWriter, r *nethttp.Request) {
	var req moveExportReq
	if err := decodeLimit(w, r, &req, maxMoveBody); err != nil {
		writeError(w, r, err)
		return
	}
	if !h.moveLimit(w, r) {
		return
	}
	f, err := h.Federation.ExportMove(r.Context(), principalFrom(r), req.To, req.Data)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, nethttp.StatusOK, f)
}

// meMove: GET /v1/me/move → {moved: Move|null, moved_from: "alice@…"|null}.
func (h *Handlers) meMove(w nethttp.ResponseWriter, r *nethttp.Request) {
	moved, from, err := h.moveState(r)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, nethttp.StatusOK, map[string]any{"moved": moved, "moved_from": from})
}

// moveState is GET /v1/me's moved and moved_from.
func (h *Handlers) moveState(r *nethttp.Request) (*moveJSON, *string, error) {
	userID := principalFrom(r).UserID
	m, err := h.Federation.Moved(r.Context(), userID)
	if err != nil {
		return nil, nil, err
	}
	f, err := h.Federation.MovedFrom(r.Context(), userID)
	if err != nil || f == "" {
		return toMove(m), nil, err
	}
	return toMove(m), &f, nil
}

type meMoveReq struct {
	OldAccount string `json:"old_account"`
}

// meMoveUpdate: PATCH /v1/me/move {old_account} → {moved}.
func (h *Handlers) meMoveUpdate(w nethttp.ResponseWriter, r *nethttp.Request) {
	var req meMoveReq
	if err := decode(w, r, &req); err != nil {
		writeError(w, r, err)
		return
	}
	m, err := h.Federation.SetOldAccount(r.Context(), principalFrom(r), strings.TrimSpace(req.OldAccount))
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, nethttp.StatusOK, map[string]any{"moved": toMove(m)})
}

// meMoveUndo: DELETE /v1/me/move → 204.
func (h *Handlers) meMoveUndo(w nethttp.ResponseWriter, r *nethttp.Request) {
	if err := h.Federation.UndoMove(r.Context(), principalFrom(r)); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(nethttp.StatusNoContent)
}
