// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// hyper.go measures the pointer-only handles and queue counters used for HTTP/1
// handoff. No Request<B>, Envelope<T,U> or queue payload layout is read.
package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import "errors"

const (
	hyperSenderType   = "hyper::client::dispatch::Sender"
	hyperReceiverType = "hyper::client::dispatch::Receiver"
	tokioSenderType   = "tokio::sync::mpsc::unbounded::UnboundedSender"
	tokioReceiverType = "tokio::sync::mpsc::unbounded::UnboundedReceiver"
	tokioQueueType    = "tokio::sync::mpsc::chan::UnboundedQueue"
)

var hyperTypes = []typeMeasurement{
	{"hyper", hyperSenderType, []string{hyperSenderType + "<http::request::Request<*"}, "", map[string]measuredField{
		"inner": {[]string{"inner"}, rustWordSize},
	}},
	{"hyper", hyperReceiverType, []string{hyperReceiverType + "<http::request::Request<*"}, "", map[string]measuredField{
		"inner": {[]string{"inner"}, rustWordSize},
	}},
}

var tokioQueueTypes = []typeMeasurement{
	{"tokio", tokioSenderType, []string{tokioSenderType + "<*"}, "", map[string]measuredField{
		"pointer": {[]string{"chan.inner.ptr.pointer"}, rustWordSize},
	}},
	{"tokio", tokioReceiverType, []string{tokioReceiverType + "<*"}, "", map[string]measuredField{
		"channel": {[]string{"chan"}, 0},
		"pointer": {[]string{"chan.inner.ptr.pointer"}, rustWordSize},
	}},
	{"tokio", tokioQueueType, []string{"alloc::sync::ArcInner<tokio::sync::mpsc::chan::Chan<*, tokio::sync::mpsc::unbounded::Semaphore>>"}, "", map[string]measuredField{
		"sender":           {[]string{"data.tx.value"}, 0},
		"receiver":         {[]string{"data.rx_fields.__0.value.list"}, 0},
		"send_position":    {[]string{"data.tx.value.tail_position"}, rustWordSize},
		"receive_position": {[]string{"data.rx_fields.__0.value.list.index"}, rustWordSize},
	}},
}

// HyperLayouts contains offsets into library bookkeeping, independent of the
// application request body. The queue offsets start at the shared Arc allocation.
type HyperLayouts struct {
	SenderPointer, ReceiverPointer                   uint32
	SendPosition, ReceivePosition                    uint32
	UnboundedReceiverPointer, ChannelReceiverPointer uint32
	// ListSender starts at the Arc allocation; ListReceivePosition at list::Rx.
	ListSender, ListReceivePosition uint32
}

// SelectHyperLayouts requires independently measured Hyper and Tokio versions.
// Missing/ambiguous metadata disables handoff without disabling Tokio tracking.
func SelectHyperLayouts(build Build, database Database) (*HyperLayouts, error) {
	if err := database.CheckCompiler(build); err != nil {
		return nil, err
	}

	if err := database.validateReferences(); err != nil {
		return nil, err
	}

	records := map[string]TypeLayout{}
	specs := append(append([]typeMeasurement{}, hyperTypes...), tokioQueueTypes...)
	for _, spec := range specs {
		record, err := selectType(build, database, spec)
		if err != nil {
			return nil, err
		}

		records[spec.name] = record
	}

	receiver := records[tokioReceiverType].Fields
	queue := records[tokioQueueType].Fields
	if receiver["pointer"] < receiver["channel"] || queue["receive_position"] < queue["receiver"] {
		return nil, errors.New("invalid Tokio receiver field offsets")
	}

	return &HyperLayouts{
		UnboundedReceiverPointer: receiver["pointer"],
		ChannelReceiverPointer:   receiver["pointer"] - receiver["channel"],
		ListSender:               queue["sender"],
		ListReceivePosition:      queue["receive_position"] - queue["receiver"],
		SenderPointer:            records[hyperSenderType].Fields["inner"] + records[tokioSenderType].Fields["pointer"],
		ReceiverPointer:          records[hyperReceiverType].Fields["inner"] + records[tokioReceiverType].Fields["pointer"],
		SendPosition:             records[tokioQueueType].Fields["send_position"],
		ReceivePosition:          records[tokioQueueType].Fields["receive_position"],
	}, nil
}
