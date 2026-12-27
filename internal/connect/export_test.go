package connect

import (
	"context"

	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
)

// SetServe replaces the session with the ingress.
func (d *Door) SetServe(f func(context.Context, publicclaim.Options) error) { d.serve = f }
