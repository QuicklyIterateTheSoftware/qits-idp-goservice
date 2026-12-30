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
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// nodesNetwork names the network of the nodes to the device.
const nodesNetwork = "nodes"

// Nodes is the Network of the service of the nodes, called as the idp itself (qits-5348).
type Nodes struct {
	base string
	http *http.Client
	log  *slog.Logger
}

// NewNodes is a client of base, https://nodes.<domain>/nodes.
func NewNodes(base string, tokens httpx.TokenSource, log *slog.Logger) *Nodes {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &Nodes{base: base, http: &http.Client{Transport: t, Timeout: nodesTimeout}, log: log}
}

// nodesTimeout bounds one call to the service of the nodes.
const nodesTimeout = 10 * time.Second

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

// Place checks that the nodes accept d before the token is bound: a refusal here leaves the link
// good for every device.
func (n *Nodes) Place(ctx context.Context, d Device) (Network, error) {
	if err := n.Open(ctx); err != nil {
		return nil, err
	}
	here, err := n.Entries(ctx, d.Owner)
	if err != nil {
		return nil, err
	}
	isIt := func(e Entry) bool { return e.PublicKey == d.PublicKey }
	if d.Joined { // whatever name it says now, it has its own
		if slices.ContainsFunc(here, isIt) {
			return n, nil
		}
		return nil, ErrRevoked
	}
	for _, e := range here {
		if e.Name != d.Name || isIt(e) {
			continue
		}
		if e.NeverSeen {
			return nil, ErrNameUnused
		}
		return nil, ErrNameTaken
	}
	return n, nil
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
	if err != nil {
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

// call reads a 2xx answer into out. A refusal is an error with its code.
func (n *Nodes) call(ctx context.Context, method, path string, body []byte, out any) (code string, err error) {
	status, raw, err := n.send(ctx, method, path, body)
	if err != nil {
		return "", err
	}
	if status == http.StatusOK || status == http.StatusCreated {
		if err := json.Unmarshal(raw, out); err != nil {
			return "", fmt.Errorf("the nodes' answer to %s %s could not be read: %w", method, path, err)
		}
		return "", nil
	}
	var refusal struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &refusal)
	return refusal.Code, fmt.Errorf("the nodes answered %d %q to %s %s: %s", status, refusal.Code, method, path, refusal.Message)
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
