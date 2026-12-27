package auth

import (
	"context"

	"github.com/go-hypercube/go-hypercube/i18n"
)

// deliveryBody translates a complete message using auth-owned flow and fallback IDs.
func deliveryBody(ctx context.Context, message Message, channel string) (string, error) {
	purpose := "code"
	switch message.Purpose {
	case "registration":
		purpose = "registration"
	case "password reset":
		purpose = "password_reset"
	case "identifier verification":
		purpose = "identifier_verification"
	}
	return i18n.Translate(ctx, i18n.Message{ID: "auth.delivery." + channel + "." + purpose, Data: map[string]any{"Code": message.Code}})
}
