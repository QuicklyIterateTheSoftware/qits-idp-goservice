package connect

import (
	"context"

	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
)

// NetworkNames are those that a join can answer.
var NetworkNames = []string{privateNetwork, nodesNetwork}

// SetServe replaces the session with the ingress.
func (d *Door) SetServe(f func(context.Context, publicclaim.Options) error) { d.serve = f }
