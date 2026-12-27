package auth

import (
	"context"
	"time"

	"github.com/go-hypercube/go-hypercube/i18n"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	sms "github.com/go-hypercube/hypercube-sms"
)

// authNotification captures immutable auth-owned content and its originating translator.
type authNotification struct {
	// message contains the normalized destination, code, flow, and captured locale.
	message Message
	// translator contains auth catalogs composed beneath application overrides.
	translator *i18n.Translator
	// mailTemplate customizes content without routing or policy access.
	mailTemplate func(Message) (string, string)
	// smsTemplate customizes SMS content without routing or policy access.
	smsTemplate func(Message) string
}

// registrationNotification selects the fixed registration type.
type registrationNotification struct {
	// authNotification contains the captured content and fixed channel selection.
	authNotification
}

// passwordResetNotification selects the fixed password recovery type.
type passwordResetNotification struct {
	// authNotification contains the captured content and fixed channel selection.
	authNotification
}

// identifierVerificationNotification selects the fixed identifier proof type.
type identifierVerificationNotification struct {
	// authNotification contains the captured content and fixed channel selection.
	authNotification
}

// Type identifies registration verification.
func (registrationNotification) Type() string { return "auth.registration" }

// Type identifies password recovery.
func (passwordResetNotification) Type() string { return "auth.password_reset" }

// Type identifies new identifier verification.
func (identifierVerificationNotification) Type() string { return "auth.identifier_verification" }

// Channels restricts auth delivery to exactly one identifier channel.
func (n authNotification) Channels(context.Context, notification.Recipient) ([]notification.ChannelID, error) {
	if n.message.Kind == Email {
		return []notification.ChannelID{notification.ChannelMail}, nil
	}
	if n.message.Kind == Phone {
		return []notification.ChannelID{notification.ChannelSMS}, nil
	}
	return nil, ErrInvalidInput
}

// contentContext explicitly restores captured auth localization during preparation.
func (n authNotification) contentContext(ctx context.Context) context.Context {
	return i18n.WithLocale(i18n.WithTranslator(ctx, n.translator), n.translator.Match(n.message.Locale, ""))
}

// ToMail builds plain-text content while leaving sender and route validation to the adapter.
func (n authNotification) ToMail(ctx context.Context, _ notification.Recipient) (notification.MailMessage, error) {
	var subject, body string
	if n.mailTemplate != nil {
		subject, body = n.mailTemplate(n.message)
	} else {
		ctx = n.contentContext(ctx)
		var err error
		subject, err = i18n.Translate(ctx, i18n.Message{ID: "auth.delivery.subject"})
		if err != nil {
			return notification.MailMessage{}, err
		}
		body, err = deliveryBody(ctx, n.message, "email")
		if err != nil {
			return notification.MailMessage{}, err
		}
	}
	return notification.MailMessage{Message: mail.Message{Subject: subject, Text: body}}, nil
}

// ToSMS builds an ordinary SMS body using the captured auth locale.
func (n authNotification) ToSMS(ctx context.Context, _ notification.Recipient) (sms.Message, error) {
	if n.smsTemplate != nil {
		return sms.Message{Body: n.smsTemplate(n.message)}, nil
	}
	body, err := deliveryBody(n.contentContext(ctx), n.message, "sms")
	return sms.Message{Body: body}, err
}

// notificationContent captures application content hooks and the matched originating locale.
func (s *Service) notificationContent(ctx context.Context, m Message) authNotification {
	m.Locale = s.options.Translator.Match(i18n.Locale(ctx).String(), "").String()
	return authNotification{message: m, translator: s.options.Translator, mailTemplate: s.options.MailTemplate, smsTemplate: s.options.SMSTemplate}
}

// queueNotification submits exactly once after commit and accepts only one expected queued result.
func (s *Service) queueNotification(ctx context.Context, n notification.Notification, m Message, expiresAt time.Time, noop bool) error {
	var routes notification.Routes
	channel := notification.ChannelMail
	if m.Kind == Email {
		routes.Mail = &mail.Address{Address: m.To}
	} else {
		routes.SMS = m.To
		channel = notification.ChannelSMS
	}
	locale := s.options.Translator.Match(i18n.Locale(ctx).String(), "").String()
	report, err := s.options.Notifications.Queue(ctx, n, []notification.Recipient{notification.OnDemand(routes, locale)}, notification.SendOptions{ExpiresAt: expiresAt, Noop: noop})
	if err != nil || len(report.Results) != 1 {
		return ErrUnavailable
	}
	result := report.Results[0]
	if result.Error != nil || result.Status != notification.StatusQueued || result.Phase != notification.PhaseEnqueue || result.Reason != notification.ReasonNone || result.RecipientIndex != 0 || result.Delivery.Channel != channel || result.Delivery.Type != n.Type() || result.Delivery.Recipient != (notification.RecipientKey{}) {
		return ErrUnavailable
	}
	return nil
}
