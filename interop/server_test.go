package interop

import cordnruntime "github.com/bitkarrot/cordn-go/runtime"

type peer struct {
	runtime *cordnruntime.Runtime
}

func (p *peer) activeStreamCount() int {
	return p.runtime.ActiveStreams()
}
