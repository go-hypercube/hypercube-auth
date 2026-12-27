package auth

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/job"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	sms "github.com/go-hypercube/hypercube-sms"
)

// fixtureDispatcher captures prepared snapshots; core encryption is exercised by persistence tests.
type fixtureDispatcher struct {
	// mu protects snapshots during concurrent auth requests.
	mu sync.Mutex
	// payloads retains independent preparation envelopes.
	payloads [][]byte
}

// Dispatch captures a prepared job without starting a worker.
func (d *fixtureDispatcher) Dispatch(_ context.Context, _ string, p []byte, _ job.DispatchConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.payloads = append(d.payloads, append([]byte(nil), p...))
	return nil
}

// ValidateDispatch accepts the fixture's two encrypted channel contracts.
func (*fixtureDispatcher) ValidateDispatch(_ string, r job.DispatchRequirements) error {
	if !r.PayloadEncryption {
		return notification.ErrInvalidOptions
	}
	return nil
}

// testNotificationQueue preserves shared adapter preparation while exposing codes to proof tests.
type testNotificationQueue struct {
	// service performs real routing, preparation, validation, and queue reporting.
	service *notification.Service
	// messages explicitly records real delivery inputs for test-only proof completion.
	messages chan Message
	// dispatcher captures snapshots for delayed execution assertions.
	dispatcher *fixtureDispatcher
}

// newTestNotifications constructs shared mail/SMS adapters and a capturing queue.
func newTestNotifications(t *testing.T, messages chan Message, clocks ...func() time.Time) *testNotificationQueue {
	t.Helper()
	mailChannel, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { return nil })})
	must(t, err)
	smsChannel, err := notification.NewSMSChannel(notification.SMSChannelOptions{From: "+14155550100", Transport: sms.TransportFunc(func(context.Context, sms.Message) error { return nil })})
	must(t, err)
	d := &fixtureDispatcher{}
	clock := time.Now
	if len(clocks) > 0 {
		clock = clocks[0]
	}
	service, err := notification.NewService(notification.Options{Clock: clock, Channels: []notification.Channel{mailChannel, smsChannel}, Dispatcher: d, Queue: notification.QueueOptions{Enabled: true}})
	must(t, err)
	return &testNotificationQueue{service: service, messages: messages, dispatcher: d}
}

// ValidateQueue forwards shared adapter and dispatch validation.
func (q *testNotificationQueue) ValidateQueue(ids ...notification.ChannelID) error {
	return q.service.ValidateQueue(ids...)
}

// Queue prepares real snapshots and records populated real inputs for proof tests.
func (q *testNotificationQueue) Queue(ctx context.Context, n notification.Notification, r []notification.Recipient, o notification.SendOptions) (notification.Report, error) {
	report, err := q.service.Queue(ctx, n, r, o)
	if err == nil && !o.Noop && q.messages != nil {
		var m Message
		switch v := n.(type) {
		case registrationNotification:
			m = v.message
		case passwordResetNotification:
			m = v.message
		case identifierVerificationNotification:
			m = v.message
		}
		select {
		case q.messages <- m:
		case <-ctx.Done():
			return report, ctx.Err()
		}
	}
	return report, err
}
