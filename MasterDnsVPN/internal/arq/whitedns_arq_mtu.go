package arq

// WhiteDNS: hot-adjustable ARQ MTU (stream upload MTU follows the
// selected resolver group).

func (a *ARQ) SetMTU(mtu int) {
	if a == nil || mtu <= 0 {
		return
	}
	a.mu.Lock()
	a.mtu = mtu
	a.mu.Unlock()
}

func (a *ARQ) MTU() int {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.mtu
}
