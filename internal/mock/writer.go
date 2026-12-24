// Package mock gives tests a client's response writer. Only tests import
// it; production code uses internal/bufwriter.
package mock

import "github.com/semihalev/sdns/internal/bufwriter"

// Writer is the buffered writer a test reads the reply from.
type Writer = bufwriter.Writer

// NewWriter returns a Writer for a client at addr speaking proto.
func NewWriter(proto, addr string) *Writer { return bufwriter.NewWriter(proto, addr) }
