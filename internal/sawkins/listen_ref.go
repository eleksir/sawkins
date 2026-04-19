package sawkins

import (
	"net"
)

// listenerRef publishes the active listener to the accept loop without taking s.mu. The loop is
// blocked in Accept while a rebind rotates the listener; comparing the published ref tells it that
// a closed listener was replaced instead of failing fatally (F-124).
type (
	listenerRef struct {
		ln net.Listener
	}
)

// publishListener makes ln the listener the accept loop accepts on. The caller must hold s.mu,
// which also guards s.ln; the published ref only removes the accept loop's dependency on that lock,
// so a reload that drains connections cannot stall acceptance.
func (s *Server) publishListener(ln net.Listener) {
	s.ln = ln

	if ln == nil {
		s.lnRef.Store(nil)

		return
	}

	s.lnRef.Store(&listenerRef{ln: ln})
}
