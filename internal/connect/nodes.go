package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// nodesNetwork names the network of the nodes to the device.
const nodesNetwork = "nodes"

// NodesMemory is domain.NodesMemory.
type NodesMemory interface {
	HaveDevices(ctx context.Context) (bool, error)
	SetHaveDevices(ctx context.Context) error
}

// OldEntries says when the device with an id and a key joined qits-network-access, zero if it never did
// (NetworkAccess).
type OldEntries interface {
	JoinedAt(ctx context.Context, id, publicKey string) (time.Time, error)
}

// Nodes is the Network of the service of the nodes, called as the idp itself (qits-5348).
//
// A platform can be without that service, or have one that knows no devices yet. Then it has none, and nothing here
// may stop the idp. But once it has answered for devices, a phone may have moved there, and only its answer counts:
// while it gives none, every call is an error.
type Nodes struct {
	base   string
	http   *http.Client
	memory NodesMemory
	old    OldEntries
	log    *slog.Logger
	seen   atomic.Bool // what memory says, once that is yes
}

// NewNodes is a client of base, https://nodes.<domain>/nodes.
func NewNodes(base string, tokens httpx.TokenSource, memory NodesMemory, old OldEntries, log *slog.Logger) *Nodes {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &Nodes{base: base, http: &http.Client{Transport: t, Timeout: nodesTimeout}, memory: memory, old: old, log: log}
}

// nodesTimeout is short: a clean-up asks both networks, and a listener waits meanwhile.
const nodesTimeout = 10 * time.Second

var (
	// errNoDevices is the answer of a platform whose nodes know no devices.
	errNoDevices = errors.New("the nodes know no devices")
	// errRefusing comes with it when something is there and answers, but not with that: a wrong role, a proxy.
	errRefusing = errors.New("the nodes refuse the idp")
)

// NodeDevice is a device as the nodes list it.
type NodeDevice struct {
	ID        string     `json:"id"`
	Owner     string     `json:"owner"`
	PublicKey string     `json:"publicKey"`
	CreatedAt time.Time  `json:"createdAt"`
	RemovedAt *time.Time `json:"removedAt"`

	Name       string     `json:"name"`
	LastSeenAt *time.Time `json:"lastSeenAt"`
}

// Connect comes after Open: a device that is added while the entrance is off has a name and no connection. If it goes off
// in between, the same key gets the device later, or the Sweeper removes it when the token ends.
func (n *Nodes) Connect(ctx context.Context, d Device) (apigen.Connection, error) {
	id, err := n.Add(ctx, d)
	if err != nil {
		return apigen.Connection{}, err
	}
	return n.Connection(ctx, id)
}

// Open is ErrNoEntrance while no device can connect.
func (n *Nodes) Open(ctx context.Context) error {
	var e struct {
		Node    *struct{} `json:"node"`
		Problem *string   `json:"problem"`
	}
	if _, err := n.call(ctx, http.MethodGet, "/api/device-entrance", nil, &e); err != nil {
		return err
	}
	switch {
	case e.Problem != nil:
		return fmt.Errorf("%w: %s", ErrNoEntrance, *e.Problem)
	case e.Node == nil:
		return fmt.Errorf("%w: the entrance is off (`qits devices entrance set --node <name>` opens it)", ErrNoEntrance)
	}
	return nil
}

// Add registers d, or finds it, and answers its id.
func (n *Nodes) Add(ctx context.Context, d Device) (id string, _ error) {
	body, _ := json.Marshal(map[string]any{"owner": d.Owner.String(), "name": d.Name, "publicKey": d.PublicKey, "managed": d.Managed})
	var made NodeDevice
	code, err := n.call(ctx, http.MethodPost, "/api/devices", body, &made)
	switch code {
	case "name-taken":
		return "", ErrNameTaken
	case "key-removed":
		return "", ErrRevoked
	case "key-in-use":
		return "", ErrRefused
	case "too-many-devices":
		return "", ErrTooMany
	}
	if err == nil && made.ID == "" {
		err = errors.New("the nodes' answer is no device")
	}
	return made.ID, err
}

// Connection is how a device connects.
func (n *Nodes) Connection(ctx context.Context, id string) (apigen.Connection, error) {
	var c struct {
		Device       string   `json:"device"`
		Address      string   `json:"address"`
		AddressRange string   `json:"addressRange"`
		DNS          string   `json:"dns"`
		Domain       string   `json:"domain"`
		MTU          int32    `json:"mtu"`
		PublicKey    string   `json:"publicKey"`
		Endpoint     string   `json:"endpoint"`
		AllowedIPs   []string `json:"allowedIps"`
	}
	if code, err := n.call(ctx, http.MethodGet, "/api/devices/"+url.PathEscape(id)+"/connection", nil, &c); code == "no-entrance" {
		return apigen.Connection{}, fmt.Errorf("%w: %w", ErrNoEntrance, err)
	} else if err != nil {
		return apigen.Connection{}, err
	}
	if c.Device == "" || c.Address == "" || c.DNS == "" || c.PublicKey == "" || c.Endpoint == "" || len(c.AllowedIPs) == 0 {
		return apigen.Connection{}, errors.New("the nodes' answer is no whole connection")
	}
	return apigen.Connection{
		Network: nodesNetwork, ID: c.Device, Address: c.Address, AddressRange: c.AddressRange, Dns: c.DNS, Domain: c.Domain, Mtu: c.MTU,
		Server: apigen.ConnectionServer{PublicKey: c.PublicKey, Endpoint: c.Endpoint, AllowedIps: c.AllowedIPs},
	}, nil
}

func (n *Nodes) Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error {
	devices, err := n.Devices(ctx, owner)
	if errors.Is(err, errNoDevices) {
		return nil
	} else if err != nil {
		return err
	}
	for _, d := range devices {
		if d.PublicKey != publicKey {
			continue
		}
		if !since.IsZero() && d.CreatedAt.IsZero() {
			return fmt.Errorf("the nodes do not say since when device %s is connected", d.ID)
		}
		if d.CreatedAt.Before(since) {
			continue
		}
		if !since.IsZero() { // a phone that moved is as old as its old entry, not as its move
			joined, err := n.old.JoinedAt(ctx, d.ID, d.PublicKey)
			if err != nil {
				return err
			}
			if !joined.IsZero() && joined.Before(since) {
				continue
			}
		}
		if err := n.Remove(ctx, d.ID); err != nil {
			return err
		}
	}
	return nil
}

// Devices are the active devices of owner.
func (n *Nodes) Devices(ctx context.Context, owner uuid.UUID) ([]NodeDevice, error) {
	var list struct {
		Devices []NodeDevice `json:"devices"`
	}
	_, err := n.call(ctx, http.MethodGet, "/api/devices?owner="+owner.String(), nil, &list)
	return list.Devices, err
}

// Entries are the devices of owner that were not removed.
func (n *Nodes) Entries(ctx context.Context, owner uuid.UUID) ([]Entry, error) {
	devices, err := n.Devices(ctx, owner)
	out := make([]Entry, 0, len(devices))
	for _, d := range devices {
		out = append(out, Entry{Name: d.Name, PublicKey: d.PublicKey, NeverSeen: d.LastSeenAt == nil})
	}
	return out, err
}

// Remove disconnects a device for good.
func (n *Nodes) Remove(ctx context.Context, id string) error {
	_, err := n.call(ctx, http.MethodDelete, "/api/devices/"+url.PathEscape(id), nil, &NodeDevice{})
	return err
}

// Active is the device with the id, nil when there is none or it was removed. It is errNoDevices while the nodes
// were never seen.
func (n *Nodes) Active(ctx context.Context, id uuid.UUID) (*NodeDevice, error) {
	var d NodeDevice
	code, err := n.call(ctx, http.MethodGet, "/api/devices/"+id.String(), nil, &d)
	switch {
	case code == unknownDevice && !errors.Is(err, errNoDevices):
		return nil, nil
	case err != nil:
		return nil, err
	case d.ID != id.String() || d.Owner == "":
		return nil, fmt.Errorf("the nodes' answer is not the device %s", id)
	case d.RemovedAt != nil:
		return nil, nil
	}
	return &d, nil
}

// RemoveMoved removes what the device with the id and key became at the nodes. Anybody can register the id there: a
// device with another key goes only if it belongs to one of users.
func (n *Nodes) RemoveMoved(ctx context.Context, id uuid.UUID, publicKey string, users []uuid.UUID) (removed bool, _ error) {
	d, err := n.Active(ctx, id)
	if err != nil || d == nil {
		return false, err
	}
	if d.PublicKey != publicKey && !slices.ContainsFunc(users, func(u uuid.UUID) bool { return u.String() == d.Owner }) {
		return false, nil
	}
	return true, n.Remove(ctx, d.ID)
}

// watchEvery is how often a platform is asked whether its nodes know devices, until they do.
const watchEvery = 5 * time.Minute

// Watch asks until the nodes have answered for devices once, long before the first phone moves there.
func (n *Nodes) Watch(ctx context.Context) {
	for {
		if n.Look(ctx) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(watchEvery):
		}
	}
}

// Look is one round of Watch.
func (n *Nodes) Look(ctx context.Context) (known bool) {
	if known, err := n.known(ctx); err == nil && known {
		return true
	}
	_, err := n.call(ctx, http.MethodGet, "/api/device-entrance", nil, &struct{}{})
	if err != nil {
		n.log.Debug("the nodes do not answer for devices", "error", err)
	}
	return n.seen.Load()
}

func (n *Nodes) known(ctx context.Context) (bool, error) {
	if n.seen.Load() {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	known, err := n.memory.HaveDevices(ctx)
	if known && err == nil {
		n.seen.Store(true)
	}
	return known, err
}

// answered remembers that the nodes know devices. The answer counts only once that is written: the next question may
// find them away.
func (n *Nodes) answered(ctx context.Context) error {
	if known, err := n.known(ctx); err != nil || known {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	if err := n.memory.SetHaveDevices(ctx); err != nil {
		return err
	}
	n.seen.Store(true)
	n.log.Info("the nodes know devices; from now on their silence is no answer")
	return nil
}

// silent is what a call that the nodes did not answer for devices comes to.
func (n *Nodes) silent(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return err
	}
	known, unread := n.known(ctx)
	if unread != nil {
		return errors.Join(err, unread)
	}
	if known {
		return err
	}
	return fmt.Errorf("%w: %w", errNoDevices, err)
}

// unknownDevice is the one refusal that only nodes with devices give.
const unknownDevice = "unknown-device"

// call reads a 2xx answer into out. A refusal is an error with its code. Only a 2xx that can be read, or
// unknownDevice, shows that the nodes know devices: a proxy, a sign-in or an older service refuses too.
func (n *Nodes) call(ctx context.Context, method, path string, body []byte, out any) (code string, err error) {
	status, raw, err := n.send(ctx, method, path, body)
	if err != nil {
		return "", n.silent(ctx, err)
	}
	if status == http.StatusOK || status == http.StatusCreated {
		if err := json.Unmarshal(raw, out); err != nil {
			return "", n.silent(ctx, fmt.Errorf("%w: their answer to %s %s could not be read: %w", errRefusing, method, path, err))
		}
		return "", n.answered(ctx)
	}
	var refusal struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &refusal)
	err = fmt.Errorf("the nodes answered %d %q to %s %s: %s", status, refusal.Code, method, path, refusal.Message)
	if status == http.StatusNotFound && refusal.Code == unknownDevice {
		if unwritten := n.answered(ctx); unwritten != nil {
			return "", unwritten
		}
		return refusal.Code, err
	}
	if status != http.StatusNotFound || refusal.Code != "" { // a service from before the devices has no such path
		err = fmt.Errorf("%w: %w", errRefusing, err)
	}
	return refusal.Code, n.silent(ctx, err)
}

func (n *Nodes) send(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, n.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("the nodes could not be asked: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := n.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("the nodes could not be asked: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("the nodes' answer could not be read: %w", err)
	}
	return res.StatusCode, raw, nil
}
