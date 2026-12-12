package auth

import (
	"embed"
	"io/fs"
	"sync"

	"github.com/go-hypercube/go-hypercube/i18n"
)

// catalogs embeds auth-owned browser, API, and delivery messages.
//
//go:embed locales/*.json
var catalogs embed.FS

// defaultAuthTranslator composes immutable standalone defaults once.
var defaultAuthTranslator = sync.OnceValues(func() (*i18n.Translator, error) {
	base, err := i18n.Default()
	if err != nil {
		return nil, err
	}
	return base.WithDefaults(Catalogs())
})

// Catalogs returns the bundled English and Arabic JSON catalogs for applications
// composing translators independently of the plugin lifecycle.
func Catalogs() fs.FS { return catalogs }

// TranslationCatalogs supplies auth defaults before application plugin registration.
func (p *Plugin) TranslationCatalogs() fs.FS { return Catalogs() }

// withAuthTranslations adds defaults while preserving application overrides and
// already composed plugin catalogs. Core-only defaults use the shared snapshot.
func withAuthTranslations(base *i18n.Translator) (*i18n.Translator, error) {
	core, err := i18n.Default()
	if err != nil {
		return nil, err
	}
	if base == nil || base == core {
		return defaultAuthTranslator()
	}
	return base.WithDefaults(Catalogs())
}
