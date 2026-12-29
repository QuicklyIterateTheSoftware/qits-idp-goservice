package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// privateNetwork names the network of qits-network-access to the device.
const privateNetwork = "qits-private"

// NetworkAccess is the Network of qits-network-access, called as the idp itself.
type NetworkAccess struct {
	base string
	http *http.Client
}

// NewNetworkAccess is a client of base, https://network-access.qits.<domain>/network-access.
func NewNetworkAccess(base string, tokens httpx.TokenSource) *NetworkAccess {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &NetworkAccess{base: base, http: &http.Client{Transport: t, Timeout: connectTimeout}}
}

// tunnel is its answer to an enrollment.
type tunnel struct {
	PeerID   string `json:"peerId"`
	TunnelIP string `json:"tunnelIp"`
	Edge     struct {
		PublicKey     string   `json:"publicKey"`
		PublicAddress string   `json:"publicAddress"`
		ListenPort    int      `json:"listenPort"`
		DNSAddress    string   `json:"dnsAddress"`
		TunnelCIDR    string   `json:"tunnelCidr"`
		MTU           int32    `json:"mtu"`
		Domain        string   `json:"domain"`
		RoutedCIDRs   []string `json:"routedCidrs"`
	} `json:"edge"`
}

func (n *NetworkAccess) Connect(ctx context.Context, d Device) (apigen.Connection, error) {
	management := "MANUAL"
	if d.Managed {
		management = "CLIENT"
	}
	body, _ := json.Marshal(map[string]string{"ownerUserId": d.Owner.String(), "name": d.Name, "publicKey": d.PublicKey, "management": management})
	status, raw, err := n.send(ctx, http.MethodPost, "/api/enrollments", body)
	if err != nil {
		return apigen.Connection{}, err
	}
	if status != http.StatusCreated {
		var refusal struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &refusal)
		if status == http.StatusConflict {
			switch refusal.Error {
			case "name-taken":
				return apigen.Connection{}, ErrNameTaken
			case "revoked":
				return apigen.Connection{}, ErrRevoked
			case "key-taken": // somebody else's device
				return apigen.Connection{}, ErrRefused
			}
		}
		return apigen.Connection{}, fmt.Errorf("network-access answered %d %q to an enrollment: %s", status, refusal.Error, refusal.Message)
	}
	var t tunnel
	if err := json.Unmarshal(raw, &t); err != nil {
		return apigen.Connection{}, fmt.Errorf("network-access's answer to an enrollment is no tunnel: %w", err)
	}
	e := t.Edge
	if t.PeerID == "" || t.TunnelIP == "" || e.PublicKey == "" || e.PublicAddress == "" || e.ListenPort == 0 || e.DNSAddress == "" {
		return apigen.Connection{}, fmt.Errorf("network-access's answer to an enrollment is no whole tunnel")
	}
	return apigen.Connection{
		Network: privateNetwork, ID: t.PeerID, Address: t.TunnelIP, AddressRange: e.TunnelCIDR, Dns: e.DNSAddress, Domain: e.Domain, Mtu: e.MTU,
		Server: apigen.ConnectionServer{
			PublicKey: e.PublicKey, Endpoint: net.JoinHostPort(e.PublicAddress, strconv.Itoa(e.ListenPort)),
			AllowedIps: append([]string{e.DNSAddress + "/32"}, e.RoutedCIDRs...),
		},
	}, nil
}

func (n *NetworkAccess) Disconnect(ctx context.Context, owner uuid.UUID, publicKey string, since time.Time) error {
	peers, err := n.Peers(ctx, owner)
	if err != nil {
		return err
	}
	for _, p := range peers {
		if p.PublicKey == publicKey && !since.IsZero() && p.CreatedAt.IsZero() {
			return fmt.Errorf("network-access does not say since when device %s is connected", p.ID)
		}
		if p.PublicKey == publicKey && !p.CreatedAt.Before(since) {
			if err := n.Revoke(ctx, p.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// Peer is a device as qits-network-access lists it.
type Peer struct {
	ID        string    `json:"id"`
	PublicKey string    `json:"publicKey"`
	CreatedAt time.Time `json:"createdAt"`

	Name        string `json:"name"`
	OwnerUserID string `json:"ownerUserId"`
}

// Open is nil: only the enrollment says whether there is an edge.
func (n *NetworkAccess) Open(context.Context) error { return nil }

// Entries are the active devices of owner.
func (n *NetworkAccess) Entries(ctx context.Context, owner uuid.UUID) ([]Entry, error) {
	peers, err := n.Peers(ctx, owner)
	out := make([]Entry, 0, len(peers))
	for _, p := range peers {
		out = append(out, Entry{Name: p.Name, PublicKey: p.PublicKey})
	}
	return out, err
}

// Peers are the active devices of owner.
func (n *NetworkAccess) Peers(ctx context.Context, owner uuid.UUID) ([]Peer, error) {
	return n.peers(ctx, "&owner="+owner.String())
}

// AllPeers are the active devices of everybody.
func (n *NetworkAccess) AllPeers(ctx context.Context) ([]Peer, error) { return n.peers(ctx, "") }

func (n *NetworkAccess) peers(ctx context.Context, filter string) ([]Peer, error) {
	status, raw, err := n.send(ctx, http.MethodGet, "/api/peers?kind=DEVICE&status=ACTIVE"+filter, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("network-access answered %d when asked for its devices", status)
	}
	var peers []Peer
	if err := json.Unmarshal(raw, &peers); err != nil {
		return nil, fmt.Errorf("network-access's list of devices could not be read: %w", err)
	}
	return peers, nil
}

// JoinedAt is OldEntries. An entry that ended counts too.
func (n *NetworkAccess) JoinedAt(ctx context.Context, id, publicKey string) (time.Time, error) {
	status, raw, err := n.send(ctx, http.MethodGet, "/api/peers/"+url.PathEscape(id), nil)
	if err != nil {
		return time.Time{}, err
	}
	var p struct {
		Peer
		Message string `json:"message"` // of its own 404; a proxy's has none
	}
	unread := json.Unmarshal(raw, &p)
	switch {
	case unread == nil && status == http.StatusNotFound && p.Message != "":
		return time.Time{}, nil
	case unread != nil || status != http.StatusOK || p.ID != id || p.CreatedAt.IsZero():
		return time.Time{}, fmt.Errorf("network-access answered %d and no device when asked for %s", status, id)
	case p.PublicKey != publicKey: // somebody registered a stranger's id at the nodes
		return time.Time{}, nil
	}
	return p.CreatedAt, nil
}

// Revoke disconnects a device for good.
func (n *NetworkAccess) Revoke(ctx context.Context, peerID string) error {
	status, _, err := n.send(ctx, http.MethodPost, "/api/peers/"+url.PathEscape(peerID)+"/revoke", nil)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("network-access answered %d to the revoke of device %s", status, peerID)
	}
	return err
}

// Moved ends the entry of a phone that is at the nodes, which stays signed in. A version from before it answers 404.
func (n *NetworkAccess) Moved(ctx context.Context, peerID string) error {
	status, _, err := n.send(ctx, http.MethodPost, "/api/peers/"+url.PathEscape(peerID)+"/moved", nil)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("network-access answered %d when told that device %s moved", status, peerID)
	}
	return err
}

func (n *NetworkAccess) send(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, n.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("network-access could not be asked: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := n.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("network-access could not be asked: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("network-access's answer could not be read: %w", err)
	}
	return res.StatusCode, raw, nil
}

// connectTimeout bounds what a join waits for the network. The sweeper leaves a token alone for a
// minute after its end, so no join is still under way then.
const connectTimeout = 20 * time.Second
