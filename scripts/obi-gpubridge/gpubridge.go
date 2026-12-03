// Package gpubridge re-exports OBI's GPU device metrics agent.
//
// The agent and the tracker of the processes that use the GPUs live in
// go.opentelemetry.io/obi/pkg/internal/gpuolly, which only the packages under
// go.opentelemetry.io/obi/pkg can import.
package gpubridge

import (
	"context"

	"go.opentelemetry.io/obi/pkg/internal/gpuolly"
	"go.opentelemetry.io/obi/pkg/internal/gpuolly/agent"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

// TrackProcesses makes the application pipeline that is later built with
// ctxInfo track the processes it instruments, so that Run can report the GPU
// usage of each of them. It must be called before that pipeline is built.
func TrackProcesses(ctxInfo *global.ContextInfo) {
	ctxInfo.GPUProcesses = gpuolly.NewProcesses()
}

// Run reports the GPU device metrics through the metric exporters that cfg
// enables, until ctx is done.
func Run(ctx context.Context, ctxInfo *global.ContextInfo, cfg *obi.Config) error {
	return agent.Run(ctx, ctxInfo, cfg)
}
