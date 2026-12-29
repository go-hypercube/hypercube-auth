package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-hypercube/go-hypercube/i18n"
	"golang.org/x/text/language"

	"github.com/go-hypercube/go-hypercube/database/sqltime"
	notification "github.com/go-hypercube/hypercube-notification"
	"github.com/stretchr/testify/require"
)

// capturedQueue records auth submissions and scripts exact enqueue outcomes.
type capturedQueue struct {
	// submissions retains each prepared request for assertions.
	submissions []capturedSubmission
	// report overrides a successful report when supplied.
	report *notification.Report
	// err scripts an enqueue failure.
	err error
}

// capturedSubmission retains the caller's immutable notification input and policy.
type capturedSubmission struct {
	// notice is the auth-owned content builder.
	notice notification.Notification
	// recipients are the submitted routes.
	recipients []notification.Recipient
	// options captures expiry and no-op disposition.
	options notification.SendOptions
}

// ValidateQueue accepts the fixture's configured channels without effects.
func (*capturedQueue) ValidateQueue(...notification.ChannelID) error { return nil }

// Queue captures a single submission and returns its scripted outcome.
func (q *capturedQueue) Queue(ctx context.Context, n notification.Notification, r []notification.Recipient, o notification.SendOptions) (notification.Report, error) {
	q.submissions = append(q.submissions, capturedSubmission{n, append([]notification.Recipient(nil), r...), o})
	if q.report != nil {
		return *q.report, q.err
	}
	ids, err := n.Channels(ctx, r[0])
	if err != nil {
		return notification.Report{}, err
	}
	return notification.Report{Results: []notification.Result{{RecipientIndex: 0, Delivery: notification.Delivery{Type: n.Type(), Channel: ids[0]}, Phase: notification.PhaseEnqueue, Status: notification.StatusQueued}}}, q.err
}

// TestAuthNotificationOutcomes applies identical outcome policy to real and dummy submissions.
func TestAuthNotificationOutcomes(t *testing.T) {
	for _, dummy := range []bool{false, true} {
		for _, status := range []notification.Status{notification.StatusQueued, notification.StatusSuppressed, notification.StatusExpired, notification.StatusSkipped, notification.StatusEnqueueUncertain} {
			t.Run(string(status)+map[bool]string{true: "/dummy", false: "/real"}[dummy], func(t *testing.T) {
				f := newFixture(t, nil)
				if dummy {
					f.register(t, "queue@example.com", SessionGuard)
					f.clock.Advance(time.Minute)
				}
				q := &capturedQueue{report: &notification.Report{Results: []notification.Result{{Phase: notification.PhaseEnqueue, Status: status, Delivery: notification.Delivery{Channel: notification.ChannelMail, Type: "auth.registration"}}}}}
				f.s.options.Notifications = q
				token, err := f.s.BeginRegistration(f.ctx, Email, "Queue@Example.com", "ip")
				if status == notification.StatusQueued {
					require.NoError(t, err)
					require.NotEmpty(t, token)
				} else {
					require.ErrorIs(t, err, ErrUnavailable)
					require.Empty(t, token)
				}
				require.Len(t, q.submissions, 1)
				got := q.submissions[0]
				require.Equal(t, dummy, got.options.Noop)
				require.Len(t, got.recipients, 1)
				require.Empty(t, got.recipients[0].Key)
				require.Equal(t, "queue@example.com", got.recipients[0].Routes.Mail.Address)
				require.False(t, got.options.ExpiresAt.IsZero())
				var expires time.Time
				require.NoError(t, f.db.QueryRow("SELECT expires_at FROM auth_challenges WHERE purpose='register' ORDER BY expires_at DESC LIMIT 1").Scan(sqltime.Scan(&expires)))
				require.True(t, got.options.ExpiresAt.Equal(expires))
			})
		}
	}
}

// TestAuthEnqueueFailureNeverResubmits retains committed challenges after queue failure.
func TestAuthEnqueueFailureNeverResubmits(t *testing.T) {
	f := newFixture(t, nil)
	q := &capturedQueue{err: errors.New("SECRET_QUEUE_ERROR")}
	f.s.options.Notifications = q
	token, err := f.s.BeginPasswordReset(f.ctx, Email, "unknown@example.com", "ip")
	require.Empty(t, token)
	require.ErrorIs(t, err, ErrUnavailable)
	require.NotContains(t, err.Error(), "SECRET")
	require.Len(t, q.submissions, 1)
	require.True(t, q.submissions[0].options.Noop)
	var count int
	require.NoError(t, f.db.QueryRow("SELECT COUNT(*) FROM auth_challenges").Scan(&count))
	require.Equal(t, 1, count)
}

// TestAuthNotificationContent preserves exact catalogs, overrides, templates, and captured locale.
func TestAuthNotificationContent(t *testing.T) {
	f := newFixture(t, nil)
	for _, tc := range []struct{ locale, purpose, subject, mail, sms string }{
		{"en", "registration", "Your authentication code", "Your registration code is: 123456\r\nIf you did not request this code, ignore this message.", "Your registration code is 123456"},
		{"en", "password reset", "Your authentication code", "Your password reset code is: 123456\r\nIf you did not request this code, ignore this message.", "Your password reset code is 123456"},
		{"en", "identifier verification", "Your authentication code", "Your identifier verification code is: 123456\r\nIf you did not request this code, ignore this message.", "Your identifier verification code is 123456"},
		{"en", "unknown", "Your authentication code", "Your authentication code is: 123456\r\nIf you did not request this code, ignore this message.", "Your authentication code is 123456"},
		{"ar", "registration", "رمز المصادقة الخاص بك", "رمز التسجيل الخاص بك: 123456\r\nإذا لم تطلب هذا الرمز، فتجاهل هذه الرسالة.", "رمز التسجيل الخاص بك: 123456"},
		{"ar", "password reset", "رمز المصادقة الخاص بك", "رمز إعادة تعيين كلمة المرور الخاص بك: 123456\r\nإذا لم تطلب هذا الرمز، فتجاهل هذه الرسالة.", "رمز إعادة تعيين كلمة المرور الخاص بك: 123456"},
		{"ar", "identifier verification", "رمز المصادقة الخاص بك", "رمز التحقق من البريد الإلكتروني أو الهاتف الخاص بك: 123456\r\nإذا لم تطلب هذا الرمز، فتجاهل هذه الرسالة.", "رمز التحقق من البريد الإلكتروني أو الهاتف الخاص بك: 123456"},
		{"ar", "unknown", "رمز المصادقة الخاص بك", "رمز المصادقة الخاص بك: 123456\r\nإذا لم تطلب هذا الرمز، فتجاهل هذه الرسالة.", "رمز المصادقة الخاص بك: 123456"},
	} {
		t.Run(tc.locale+"/"+tc.purpose, func(t *testing.T) {
			ctx := i18n.WithLocale(t.Context(), language.Make(tc.locale))
			n := f.s.notificationContent(ctx, Message{Kind: Email, To: "private@example.com", Purpose: tc.purpose, Code: "123456"})
			got, err := n.ToMail(t.Context(), notification.Recipient{})
			require.NoError(t, err)
			require.Equal(t, tc.subject, got.Message.Subject)
			require.Equal(t, tc.mail, got.Message.Text)
			require.Empty(t, got.Message.HTML)
			body, err := n.ToSMS(t.Context(), notification.Recipient{})
			require.NoError(t, err)
			require.Equal(t, tc.sms, body.Body)
		})
	}
	translator, err := i18n.New(i18n.Options{Catalogs: fstest.MapFS{"app.ar.json": {Data: []byte(`{"auth.delivery.subject":"عنوان التطبيق","auth.delivery.email.registration":"بريد التطبيق {{.Code}}","auth.delivery.sms.registration":"رسالة التطبيق {{.Code}}"}`)}}})
	require.NoError(t, err)
	translator, err = withAuthTranslations(translator)
	require.NoError(t, err)
	f.s.options.Translator = translator
	n := f.s.notificationContent(i18n.WithLocale(t.Context(), language.Arabic), Message{Kind: Email, Purpose: "registration", Code: "123456"})
	got, err := n.ToMail(t.Context(), notification.Recipient{})
	require.NoError(t, err)
	require.Equal(t, "عنوان التطبيق", got.Message.Subject)
	require.Equal(t, "بريد التطبيق 123456", got.Message.Text)
	body, err := n.ToSMS(t.Context(), notification.Recipient{})
	require.NoError(t, err)
	require.Equal(t, "رسالة التطبيق 123456", body.Body)
	f.s.options.MailTemplate = func(m Message) (string, string) { return m.Locale + ":" + m.Purpose, m.Code }
	f.s.options.SMSTemplate = func(m Message) string { return m.Locale + ":" + m.Code }
	n = f.s.notificationContent(i18n.WithLocale(t.Context(), language.Arabic), Message{Kind: Email, Purpose: "registration", Code: "654321"})
	got, err = n.ToMail(t.Context(), notification.Recipient{})
	require.NoError(t, err)
	require.Equal(t, "ar:registration", got.Message.Subject)
	require.Equal(t, "654321", got.Message.Text)
	body, err = n.ToSMS(t.Context(), notification.Recipient{})
	require.NoError(t, err)
	require.Equal(t, "ar:654321", body.Body)
}

// retryNotificationStore rolls back one successful callback then advances the clock before retry.
type retryNotificationStore struct {
	// Store supplies real serializable repository transactions.
	Store
	// advance moves the challenge clock between transaction attempts.
	advance func()
	// fail aborts the operation after the first attempt instead of retrying.
	fail bool
}

// Transact retries without committing the first attempt's saved challenge.
func (s retryNotificationStore) Transact(ctx context.Context, fn func(Repository) error) error {
	retry := errors.New("rollback first attempt")
	err := s.Store.Transact(ctx, func(r Repository) error {
		if err := fn(r); err != nil {
			return err
		}
		return retry
	})
	if !errors.Is(err, retry) {
		return err
	}
	if s.fail {
		return retry
	}
	s.advance()
	return s.Store.Transact(ctx, fn)
}

// TestNotificationSubmissionFollowsFinalCommit proves retries submit once with the successful expiry.
func TestNotificationSubmissionFollowsFinalCommit(t *testing.T) {
	for _, flow := range []string{"registration", "recovery", "identifier"} {
		for _, fail := range []bool{false, true} {
			t.Run(flow+map[bool]string{true: "/rollback", false: "/retry"}[fail], func(t *testing.T) {
				f := newFixture(t, nil)
				var principal Principal
				if flow != "registration" {
					created := f.register(t, "retry@example.com", BearerGuard)
					principal = *created.Principal
					f.clock.Advance(time.Minute)
				}
				q := &capturedQueue{}
				f.s.options.Notifications = q
				f.s.store = retryNotificationStore{Store: f.store, advance: func() { f.clock.Advance(time.Minute) }, fail: fail}
				var token string
				var err error
				switch flow {
				case "registration":
					token, err = f.s.BeginRegistration(f.ctx, Phone, "+14155550123", "ip")
				case "recovery":
					token, err = f.s.BeginPasswordReset(f.ctx, Email, "retry@example.com", "ip")
				case "identifier":
					token, err = f.s.BeginIdentifierChange(f.ctx, principal, Phone, "+14155550123", "")
				}
				if fail {
					require.Error(t, err)
					require.Empty(t, q.submissions)
					return
				}
				require.NoError(t, err)
				require.Len(t, q.submissions, 1)
				var c Challenge
				require.NoError(t, f.store.Transact(f.ctx, func(r Repository) error { var err error; c, err = r.GetChallenge(digest(token)); return err }))
				require.Equal(t, c.ExpiresAt, q.submissions[0].options.ExpiresAt)
				require.Equal(t, f.clock.Now().Add(f.s.options.ChallengeLifetime), c.ExpiresAt)
			})
		}
	}
}

// TestAuthNotificationFlowMatrix restricts every flow and eligibility branch to one on-demand mail/SMS submission.
func TestAuthNotificationFlowMatrix(t *testing.T) {
	for _, kind := range []IdentifierKind{Email, Phone} {
		for _, flow := range []string{"registration-new", "registration-existing", "recovery-eligible", "recovery-unknown", "recovery-disabled", "recovery-passwordless", "identifier"} {
			t.Run(string(kind)+"/"+flow, func(t *testing.T) {
				f := newFixture(t, nil)
				value := "flow@example.com"
				channel := notification.ChannelMail
				if kind == Phone {
					value = "+14155550123"
					channel = notification.ChannelSMS
				}
				var principal Principal
				if flow != "registration-new" && flow != "recovery-unknown" {
					token, err := f.s.BeginRegistration(f.ctx, kind, value, "seed")
					require.NoError(t, err)
					m := f.message(t)
					result, err := f.s.CompleteRegistration(f.ctx, token, m.Code, testPassword, LoginOptions{Guard: BearerGuard})
					require.NoError(t, err)
					principal = *result.Principal
					f.clock.Advance(time.Minute)
				}
				if flow == "recovery-disabled" {
					require.NoError(t, f.s.DisableUser(f.ctx, principal.UserID))
				}
				if flow == "recovery-passwordless" {
					_, err := f.db.Exec("DELETE FROM auth_passwords WHERE user_id=(SELECT id FROM auth_users WHERE public_id=?)", principal.UserID)
					require.NoError(t, err)
				}
				q := &capturedQueue{}
				f.s.options.Notifications = q
				typ := "auth.registration"
				var err error
				switch {
				case strings.HasPrefix(flow, "registration-"):
					_, err = f.s.BeginRegistration(f.ctx, kind, value, "ip")
				case strings.HasPrefix(flow, "recovery-"):
					typ = "auth.password_reset"
					_, err = f.s.BeginPasswordReset(f.ctx, kind, value, "ip")
				default:
					typ = "auth.identifier_verification"
					value = "new@example.com"
					if kind == Phone {
						value = "+14155550456"
					}
					_, err = f.s.BeginIdentifierChange(f.ctx, principal, kind, value, "")
				}
				require.NoError(t, err)
				require.Len(t, q.submissions, 1)
				got := q.submissions[0]
				require.Equal(t, typ, got.notice.Type())
				ids, err := got.notice.Channels(f.ctx, got.recipients[0])
				require.NoError(t, err)
				require.Equal(t, []notification.ChannelID{channel}, ids)
				require.Equal(t, flow == "registration-existing" || flow == "recovery-unknown" || flow == "recovery-disabled" || flow == "recovery-passwordless", got.options.Noop)
				require.Empty(t, got.recipients[0].Key)
				require.Len(t, got.recipients, 1)
				if kind == Email {
					require.Equal(t, value, got.recipients[0].Routes.Mail.Address)
					require.Empty(t, got.recipients[0].Routes.SMS)
				} else {
					require.Equal(t, value, got.recipients[0].Routes.SMS)
					require.Nil(t, got.recipients[0].Routes.Mail)
				}
			})
		}
	}
}
